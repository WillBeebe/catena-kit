package speculum

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/WillBeebe/nexum/v3/nex"
)

// GenerateKeyPair creates a fresh Nexum v3 signing identity (Ed25519 +
// X25519) along with its matching PublicKeyFile record.
func GenerateKeyPair(label string, now time.Time) (PrivateKeyFile, PublicKeyFile, error) {
	if label != "" {
		if err := validateTextField("label", label, MaxLabelBytes); err != nil {
			return PrivateKeyFile{}, PublicKeyFile{}, err
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC().Format(time.RFC3339Nano)

	id, err := nex.NewIdentity()
	if err != nil {
		return PrivateKeyFile{}, PublicKeyFile{}, fmt.Errorf("%w: generate nexum identity: %v", ErrInvalidKey, err)
	}
	pub, err := id.Public()
	if err != nil {
		return PrivateKeyFile{}, PublicKeyFile{}, fmt.Errorf("%w: derive public key: %v", ErrInvalidKey, err)
	}
	if err := ValidatePublicKey(pub); err != nil {
		return PrivateKeyFile{}, PublicKeyFile{}, err
	}

	pubID := pub.ID()
	edHash := Ed25519Fingerprint(pub.Signing)

	privFile := PrivateKeyFile{
		Schema:        KeyFileSchema,
		Label:         label,
		PublicID:      pubID,
		Ed25519SHA256: edHash,
		CreatedAtUTC:  nowUTC,
		Identity:      id,
		Public:        pub,
	}
	pubFile := PublicKeyFile{
		Schema:        PublicKeyFileSchema,
		Label:         label,
		PublicID:      pubID,
		Ed25519SHA256: edHash,
		CreatedAtUTC:  nowUTC,
		Public:        pub,
	}
	return privFile, pubFile, nil
}

// Ed25519Fingerprint returns the lowercase hex SHA-256 hash of a raw Ed25519
// public key.
func Ed25519Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// ValidatePublicKey verifies that pub is a valid Nexum v3 Public key with
// a 32-byte Ed25519 signing key and non-low-order X25519 key.
func ValidatePublicKey(pub nex.Public) error {
	if len(pub.Signing) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key must be %d bytes, got %d", ErrInvalidKey, ed25519.PublicKeySize, len(pub.Signing))
	}
	if allZeroBytes(pub.Signing) {
		return fmt.Errorf("%w: ed25519 public key is all zeros", ErrInvalidKey)
	}
	if err := pub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return nil
}

// ValidatePrivateKey verifies that id is a consistent Nexum v3 Identity and
// returns its derived Public key.
func ValidatePrivateKey(id nex.Identity) (nex.Public, error) {
	if len(id.Signing) != ed25519.PrivateKeySize {
		return nex.Public{}, fmt.Errorf("%w: ed25519 private key must be %d bytes, got %d", ErrInvalidKey, ed25519.PrivateKeySize, len(id.Signing))
	}
	pub, err := id.Public()
	if err != nil {
		return nex.Public{}, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if err := ValidatePublicKey(pub); err != nil {
		return nex.Public{}, err
	}
	return pub, nil
}

// SameSigner reports whether two public keys represent the same signer. It
// checks both the Nexum Public.ID() and the raw Ed25519 signing key so pairing
// the same Ed25519 key with two different X25519 keys cannot bypass distinct-
// signer enforcement.
func SameSigner(a, b nex.Public) bool {
	if a.ID() == b.ID() {
		return true
	}
	if len(a.Signing) == ed25519.PublicKeySize && len(b.Signing) == ed25519.PublicKeySize {
		if subtle.ConstantTimeCompare(a.Signing, b.Signing) == 1 {
			return true
		}
	}
	return false
}

// WriteKeyPair writes privPath (mode 0600) and pubPath (mode 0644), creating
// parent directories if needed and refusing to overwrite existing files unless
// force is true. Symlinks and aliased private/public paths are always rejected.
func WriteKeyPair(privPath, pubPath string, priv PrivateKeyFile, pub PublicKeyFile, force bool) error {
	if strings.TrimSpace(privPath) == "" || strings.TrimSpace(pubPath) == "" {
		return fmt.Errorf("%w: private and public key output paths are required", ErrMissingData)
	}
	absPriv, err := filepath.Abs(privPath)
	if err != nil {
		return fmt.Errorf("%w: resolve private key path: %v", ErrInvalidInput, err)
	}
	absPub, err := filepath.Abs(pubPath)
	if err != nil {
		return fmt.Errorf("%w: resolve public key path: %v", ErrInvalidInput, err)
	}
	if absPriv == absPub {
		return fmt.Errorf("%w: private and public key paths must be distinct", ErrInvalidInput)
	}
	if err := checkOutputPathSafety(privPath, force); err != nil {
		return err
	}
	if err := checkOutputPathSafety(pubPath, force); err != nil {
		return err
	}
	if infoPriv, errP := os.Lstat(privPath); errP == nil {
		if infoPub, errU := os.Lstat(pubPath); errU == nil && os.SameFile(infoPriv, infoPub) {
			return fmt.Errorf("%w: private and public key paths refer to the same file", ErrInvalidInput)
		}
	}
	derived, err := ValidatePrivateKey(priv.Identity)
	if err != nil {
		return err
	}
	if err := ValidatePublicKey(pub.Public); err != nil {
		return err
	}
	if derived.ID() != pub.Public.ID() || !bytes.Equal(derived.Signing, pub.Public.Signing) {
		return fmt.Errorf("%w: private and public key files do not match", ErrInvalidKey)
	}

	privBytes, err := json.MarshalIndent(priv, "", "  ")
	if err != nil {
		return err
	}
	privBytes = append(privBytes, '\n')

	pubBytes, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return err
	}
	pubBytes = append(pubBytes, '\n')

	if err := writeFileSafe(privPath, privBytes, 0o600, force); err != nil {
		return err
	}
	if err := writeFileSafe(pubPath, pubBytes, 0o644, force); err != nil {
		return err
	}
	return nil
}

// LoadPrivateKey reads and validates a PrivateKeyFile from disk.
func LoadPrivateKey(path string) (PrivateKeyFile, error) {
	if strings.TrimSpace(path) == "" {
		return PrivateKeyFile{}, fmt.Errorf("%w: private key path is required", ErrMissingData)
	}
	var kf PrivateKeyFile
	if err := readStrictJSONFile(path, &kf); err != nil {
		return PrivateKeyFile{}, err
	}
	if kf.Schema != KeyFileSchema {
		return PrivateKeyFile{}, fmt.Errorf("%w: unexpected private key schema %q", ErrInvalidKey, kf.Schema)
	}
	derived, err := ValidatePrivateKey(kf.Identity)
	if err != nil {
		return PrivateKeyFile{}, err
	}
	if err := ValidatePublicKey(kf.Public); err != nil {
		return PrivateKeyFile{}, err
	}
	if derived.ID() != kf.Public.ID() || !bytes.Equal(derived.Signing, kf.Public.Signing) || !bytes.Equal(derived.Encryption, kf.Public.Encryption) {
		return PrivateKeyFile{}, fmt.Errorf("%w: private key does not match embedded public key", ErrInvalidKey)
	}
	if kf.PublicID != derived.ID() {
		return PrivateKeyFile{}, fmt.Errorf("%w: public_id mismatch in private key file", ErrInvalidKey)
	}
	if kf.Ed25519SHA256 != Ed25519Fingerprint(derived.Signing) {
		return PrivateKeyFile{}, fmt.Errorf("%w: ed25519_sha256 mismatch in private key file", ErrInvalidKey)
	}
	return kf, nil
}

// LoadPublicKey reads and validates a separately pinned PublicKeyFile from disk.
func LoadPublicKey(path string) (PublicKeyFile, error) {
	if strings.TrimSpace(path) == "" {
		return PublicKeyFile{}, fmt.Errorf("%w: public key path is required", ErrMissingData)
	}
	var pk PublicKeyFile
	if err := readStrictJSONFile(path, &pk); err != nil {
		return PublicKeyFile{}, err
	}
	if pk.Schema != PublicKeyFileSchema {
		return PublicKeyFile{}, fmt.Errorf("%w: unexpected public key schema %q", ErrInvalidKey, pk.Schema)
	}
	if err := ValidatePublicKey(pk.Public); err != nil {
		return PublicKeyFile{}, err
	}
	if pk.PublicID != pk.Public.ID() {
		return PublicKeyFile{}, fmt.Errorf("%w: public_id does not match pinned public key", ErrInvalidKey)
	}
	if pk.Ed25519SHA256 != Ed25519Fingerprint(pk.Public.Signing) {
		return PublicKeyFile{}, fmt.Errorf("%w: ed25519_sha256 does not match pinned public key", ErrInvalidKey)
	}
	return pk, nil
}

func allZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func validateTextField(name, val string, maxLen int) error {
	if len(val) == 0 {
		return fmt.Errorf("%w: %s must not be empty", ErrMissingData, name)
	}
	if len(val) > maxLen {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidInput, name, maxLen)
	}
	if strings.TrimSpace(val) != val {
		return fmt.Errorf("%w: %s must not have leading or trailing whitespace", ErrInvalidInput, name)
	}
	for _, r := range val {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains disallowed control characters", ErrInvalidInput, name)
		}
	}
	return nil
}

func readStrictJSONFile(path string, dst any) error {
	f, info, err := openRegularFileVerified(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if info.Size() == 0 {
		return fmt.Errorf("%w: file is empty: %s", ErrMissingData, path)
	}
	if info.Size() > MaxJSONFileBytes {
		return fmt.Errorf("%w: %s exceeds max JSON size (%d bytes)", ErrInvalidInput, path, MaxJSONFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxJSONFileBytes+1))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("%w: file is empty: %s", ErrMissingData, path)
	}
	if int64(len(data)) > MaxJSONFileBytes {
		return fmt.Errorf("%w: %s exceeds max JSON size (%d bytes)", ErrInvalidInput, path, MaxJSONFileBytes)
	}
	return decodeStrictJSON(data, dst)
}

func decodeStrictJSON(data []byte, dst any) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("%w: trailing data after JSON object", ErrInvalidInput)
	}
	return nil
}

// rejectDuplicateJSONKeys rejects duplicate or case-variant JSON object keys
// at any nesting depth so encoding/json's case-insensitive matching cannot let
// a later key silently override an earlier field.
func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data after JSON value", ErrInvalidInput)
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidInput, err)
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("%w: non-string JSON object key", ErrInvalidInput)
			}
			lower := strings.ToLower(key)
			if prev, exists := seen[lower]; exists {
				return fmt.Errorf("%w: duplicate or case-variant JSON key %q (conflicts with %q)", ErrInvalidInput, key, prev)
			}
			seen[lower] = key
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}
	return nil
}

func checkOutputPathSafety(path string, force bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing to write through symlink: %s", ErrInvalidInput, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: output path is not a regular file: %s", ErrInvalidInput, path)
	}
	if !force {
		return fmt.Errorf("%w: %s", ErrFileExists, path)
	}
	return nil
}

func writeFileSafe(path string, data []byte, perm os.FileMode, force bool) error {
	if err := checkOutputPathSafety(path, force); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%w: %s", ErrFileExists, path)
			}
			return err
		}
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		return f.Close()
	}

	// When force is true, write to an exclusive 0600 temp file in the target
	// directory and atomically rename so we never write private material into
	// a pre-existing 0644 file or follow a symlink.
	tmp, err := os.CreateTemp(dir, ".speculum-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := checkOutputPathSafety(path, true); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
