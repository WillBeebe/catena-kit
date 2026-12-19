package vestigium

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultMaxGraphBytes caps persisted vestigium JSON graph files loaded via
	// Load to guard against accidental memory exhaustion (10 MiB).
	DefaultMaxGraphBytes int64 = 10 << 20

	// DefaultMaxEvidenceBytes caps local evidence files hashed via DigestFile to
	// bound streaming I/O on untrusted inputs (64 MiB).
	DefaultMaxEvidenceBytes int64 = 64 << 20
)

func splitTargetPath(path string) (dir, base string, err error) {
	if strings.TrimSpace(path) == "" {
		return "", "", fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	if strings.HasSuffix(path, "/") || strings.HasSuffix(path, string(os.PathSeparator)) {
		return "", "", fmt.Errorf("%w: path %q refers to a directory", ErrInvalidInput, path)
	}
	clean := filepath.Clean(path)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(os.PathSeparator) {
		return "", "", fmt.Errorf("%w: path %q is not a regular file", ErrInvalidInput, path)
	}
	dir = filepath.Dir(clean)
	return dir, base, nil
}

func validateRegularMode(path string, mode fs.FileMode) error {
	if mode&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing to follow symlink %q", ErrInvalidInput, path)
	}
	if !mode.IsRegular() {
		return fmt.Errorf("%w: path %q is not a regular file (%s)", ErrInvalidInput, path, describeFileMode(mode))
	}
	return nil
}

func describeFileMode(mode fs.FileMode) string {
	switch {
	case mode.IsDir():
		return "directory"
	case mode&fs.ModeSymlink != 0:
		return "symlink"
	case mode&fs.ModeNamedPipe != 0:
		return "named pipe/FIFO"
	case mode&fs.ModeSocket != 0:
		return "socket"
	case mode&fs.ModeDevice != 0:
		return "device"
	default:
		return "special file"
	}
}

var errSameFileMismatch = errors.New("same-file identity mismatch")

func verifyOpenedRegular(path string, linfo, finfo fs.FileInfo, maxBytes int64) error {
	if err := validateRegularMode(path, finfo.Mode()); err != nil {
		return err
	}
	if finfo.Size() > maxBytes {
		return fmt.Errorf("%w: %q is %d bytes (limit %d bytes)", ErrFileTooLarge, path, finfo.Size(), maxBytes)
	}
	if !os.SameFile(linfo, finfo) {
		return fmt.Errorf("%w: %w: file %q changed during open (TOCTOU mismatch)", ErrInvalidInput, errSameFileMismatch, path)
	}
	return nil
}

// probeLimit returns maxBytes+1 (one extra byte to detect oversized input)
// without overflowing int64 when maxBytes == math.MaxInt64.
func probeLimit(maxBytes int64) int64 {
	if maxBytes >= math.MaxInt64 {
		return math.MaxInt64
	}
	return maxBytes + 1
}

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("%w: maxBytes must be positive, got %d", ErrInvalidInput, maxBytes)
	}
	f, closeAll, err := openVerifiedRegularFile(path, maxBytes)
	if err != nil {
		return nil, err
	}
	defer closeAll()

	data, err := io.ReadAll(io.LimitReader(f, probeLimit(maxBytes)))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds limit of %d bytes", ErrFileTooLarge, path, maxBytes)
	}
	return data, nil
}

func digestRegularFileLimited(path string, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		return "", fmt.Errorf("%w: maxBytes must be positive, got %d", ErrInvalidInput, maxBytes)
	}
	f, closeAll, err := openVerifiedRegularFile(path, maxBytes)
	if err != nil {
		return "", err
	}
	defer closeAll()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, probeLimit(maxBytes)))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("%w: %q exceeds limit of %d bytes", ErrFileTooLarge, path, maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func normalizeOpenRootErr(path string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	return err
}
