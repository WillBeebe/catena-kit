// Package portus transfers one approved artifact into a local, owner-controlled
// directory. The caller authenticates the approval and opens the source. No
// names, paths or permissions are taken from the remote party.
//
// The root portus package uses only the Go standard library. Subpackages
// portus/grant and portus/comlinkxfer provide signed Ed25519 grants and
// resumable Comlink binary/range transports on top of this core.
package portus

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Approval pins the exact content authorized by the local owner.
type Approval struct {
	SHA256 string `json:"sha256"` // 64 lowercase hexadecimal characters
	Size   int64  `json:"size"`
}

// Options bounds one Transfer invocation.
type Options struct {
	MaxBytes int64 // Stop after this many new bytes. Zero allows the whole file.
}

// Result reports progress and verification for one Transfer call.
type Result struct {
	ResumedBytes     int64  `json:"resumed_bytes"`
	WrittenBytes     int64  `json:"written_bytes"`
	SHA256           string `json:"sha256,omitempty"` // Populated only after publication.
	AlreadyPublished bool   `json:"already_published,omitempty"`
}

var (
	ErrInterrupted = errors.New("portus: byte limit reached, resume with the same approval")
	ErrIntegrity   = errors.New("portus: content does not match approval")
	ErrBusy        = errors.New("portus: another transfer owns this partial file")
)

const bufferSize = 256 << 10

var geteuid = os.Geteuid

// PartialFilename returns the deterministic private staging filename inside
// the destination directory for a destination basename and approval.
func PartialFilename(destBase string, approved Approval) string {
	key := sha256.Sum256(fmt.Appendf(nil, "%s/%d/%s", approved.SHA256, approved.Size, destBase))
	return fmt.Sprintf(".portus-%x.part", key)
}

// Transfer reads only [0, approved.Size) from src. Supply a locally selected
// destination in an existing, trusted directory on a local filesystem supporting
// hard links and file locks. An existing destination is never replaced; if an
// existing regular file owned by the caller already matches the approval,
// Transfer verifies it in full, completes any post-link cleanup, and returns
// Result{AlreadyPublished: true, SHA256: approved.SHA256}.
//
// On interruption, repeat with the same destination and approval. A private
// partial file holds the progress. Its length is an untrusted offset. Before
// publication the whole staged file is checked against the original digest.
// Cancellation is observed between reads, including during verification.
func Transfer(ctx context.Context, src io.ReaderAt, dest string, approved Approval, opts Options) (result Result, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !IsStrictLowerHex64(approved.SHA256) || approved.Size < 0 || opts.MaxBytes < 0 || src == nil {
		return result, errors.New("portus: invalid approval, source or byte limit")
	}
	// A generic ReaderAt may represent a bounded range. Never probe outside
	// the approval, even to check for an extra byte.
	switch s := src.(type) {
	case interface{ Stat() (os.FileInfo, error) }:
		info, statErr := s.Stat()
		if statErr != nil {
			return result, statErr
		}
		if !info.Mode().IsRegular() || info.Size() != approved.Size {
			return result, ErrIntegrity
		}
	case interface{ Size() int64 }:
		if s.Size() != approved.Size {
			return result, ErrIntegrity
		}
	}
	root, name, err := openDestination(dest)
	if err != nil {
		return result, err
	}
	defer root.Close()
	part := PartialFilename(name, approved)
	if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return result, err
		}
		if err := recoverPublished(ctx, root, name, part, approved, nil); err != nil {
			return result, err
		}
		result.AlreadyPublished = true
		result.SHA256 = approved.SHA256
		return result, nil
	}
	f, err := lockPartial(root, part)
	if err != nil {
		if _, statErr := root.Lstat(name); statErr == nil {
			if recErr := recoverPublished(ctx, root, name, part, approved, nil); recErr != nil {
				return result, recErr
			}
			result.AlreadyPublished = true
			result.SHA256 = approved.SHA256
			return result, nil
		}
		return result, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return result, err
	}
	offset := info.Size()
	if offset > approved.Size {
		return result, ErrIntegrity
	}
	result.ResumedBytes = offset
	end := approved.Size
	if opts.MaxBytes > 0 && opts.MaxBytes < end-offset {
		end = offset + opts.MaxBytes
	}
	buf := make([]byte, bufferSize)
	for offset < end {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		block := buf[:min(int64(len(buf)), end-offset)]
		n, err := src.ReadAt(block, offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return result, err
		}
		if n != len(block) {
			return result, ErrIntegrity
		}
		written, err := f.WriteAt(block, offset)
		result.WrittenBytes += int64(written)
		if err != nil {
			return result, err
		}
		offset += int64(written)
	}
	if err := f.Sync(); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if offset < approved.Size {
		return result, ErrInterrupted
	}
	// Verify the bytes at rest, including everything left by earlier attempts.
	hash := sha256.New()
	for pos := int64(0); pos < approved.Size; {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		block := buf[:min(int64(len(buf)), approved.Size-pos)]
		if _, err := f.ReadAt(block, pos); err != nil {
			return result, err
		}
		hash.Write(block)
		pos += int64(len(block))
	}
	current, err := root.Lstat(part)
	if err != nil || !os.SameFile(info, current) || current.Size() != approved.Size {
		return result, ErrIntegrity
	}
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hash.Sum(nil))), []byte(approved.SHA256)) != 1 {
		return result, errors.Join(ErrIntegrity, root.Remove(part))
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	// Link is atomic and fails if another writer created name in the meantime.
	if err := root.Link(part, name); err != nil {
		if errors.Is(err, os.ErrExist) {
			if recErr := recoverPublished(ctx, root, name, part, approved, f); recErr != nil {
				return result, recErr
			}
			result.AlreadyPublished = true
			result.SHA256 = approved.SHA256
			return result, nil
		}
		return result, err
	}
	result.SHA256 = approved.SHA256
	if rmErr := root.Remove(part); rmErr != nil {
		if errors.Is(rmErr, os.ErrNotExist) && verifyPublishedSameInode(root, name, info, approved.Size) {
			return result, nil
		}
		return result, rmErr
	}
	return result, nil
}

// recoverPublished verifies an existing destination at name against approved
// without following symlinks or blocking on FIFOs. It recovers a post-link,
// pre-remove crash (Nlink==2 && SameFile(dest, part)), handles idempotent
// retries (Nlink==1) with non-blocking flock cleanup of any stale distinct-inode
// partial, and fails closed on every other state.
func recoverPublished(ctx context.Context, root *os.Root, name, part string, approved Approval, heldPart *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	df, err := openNoFollowNonBlock(root, name)
	if err != nil {
		return fmt.Errorf("portus: existing destination cannot be opened safely: %w", os.ErrExist)
	}
	defer df.Close()

	dInfo, err := df.Stat()
	if err != nil {
		return fmt.Errorf("portus: existing destination stat failed: %w", os.ErrExist)
	}
	dEntry, err := root.Lstat(name)
	if err != nil || !os.SameFile(dInfo, dEntry) || !dInfo.Mode().IsRegular() || !dEntry.Mode().IsRegular() {
		return fmt.Errorf("portus: existing destination is not a verified regular file: %w", os.ErrExist)
	}
	uid, nlink, ok := statMeta(dInfo)
	if !ok || uid != geteuid() || dInfo.Size() != approved.Size || (nlink != 1 && nlink != 2) {
		return fmt.Errorf("portus: existing destination metadata mismatch: %w", os.ErrExist)
	}

	hash := sha256.New()
	buf := make([]byte, bufferSize)
	for pos := int64(0); pos < approved.Size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		block := buf[:min(int64(len(buf)), approved.Size-pos)]
		n, readErr := df.ReadAt(block, pos)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("portus: existing destination read failed: %w", os.ErrExist)
		}
		if n != len(block) {
			return fmt.Errorf("portus: existing destination truncated during verification: %w", os.ErrExist)
		}
		hash.Write(block)
		pos += int64(n)
	}
	var extra [1]byte
	if n, rErr := df.ReadAt(extra[:], approved.Size); n > 0 || (rErr != nil && !errors.Is(rErr, io.EOF)) {
		return fmt.Errorf("portus: existing destination grew during verification: %w", os.ErrExist)
	}

	postInfo, err := df.Stat()
	if err != nil {
		return fmt.Errorf("portus: existing destination re-stat failed: %w", os.ErrExist)
	}
	postEntry, err := root.Lstat(name)
	if err != nil || !os.SameFile(dInfo, postInfo) || !os.SameFile(postInfo, postEntry) ||
		!postInfo.Mode().IsRegular() || postInfo.Size() != approved.Size {
		return fmt.Errorf("portus: existing destination changed during verification: %w", os.ErrExist)
	}
	postUID, postNlink, ok := statMeta(postInfo)
	if !ok || postUID != geteuid() {
		return fmt.Errorf("portus: existing destination owner mismatch: %w", os.ErrExist)
	}
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hash.Sum(nil))), []byte(approved.SHA256)) != 1 {
		return fmt.Errorf("portus: existing destination digest mismatch: %w", os.ErrExist)
	}

	switch postNlink {
	case 2:
		pEntry, pErr := root.Lstat(part)
		switch {
		case pErr == nil:
			if !pEntry.Mode().IsRegular() || !os.SameFile(postInfo, pEntry) {
				return fmt.Errorf("portus: existing destination has unexpected hard link: %w", os.ErrExist)
			}
			if rmErr := root.Remove(part); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return fmt.Errorf("portus: failed to remove linked partial: %w", rmErr)
			}
		case errors.Is(pErr, os.ErrNotExist):
			// A concurrent recovery or publisher may have just removed part.
			// Only accept if re-stat below proves Nlink dropped to 1 on the same inode.
		default:
			return fmt.Errorf("portus: existing destination partial stat failed: %w", os.ErrExist)
		}
		afterInfo, err := df.Stat()
		if err != nil {
			return fmt.Errorf("portus: destination post-cleanup stat failed: %w", os.ErrExist)
		}
		afterEntry, err := root.Lstat(name)
		if err != nil || !os.SameFile(postInfo, afterInfo) || !os.SameFile(afterInfo, afterEntry) ||
			!afterInfo.Mode().IsRegular() || afterInfo.Size() != approved.Size {
			return fmt.Errorf("portus: destination changed after partial cleanup: %w", os.ErrExist)
		}
		afterUID, afterNlink, ok := statMeta(afterInfo)
		if !ok || afterUID != geteuid() || afterNlink != 1 {
			return fmt.Errorf("portus: destination link count not 1 after partial cleanup: %w", os.ErrExist)
		}
		return nil

	case 1:
		if heldPart != nil {
			if heldInfo, err := heldPart.Stat(); err == nil {
				if pEntry, pErr := root.Lstat(part); pErr == nil &&
					os.SameFile(heldInfo, pEntry) && !os.SameFile(postInfo, heldInfo) {
					_ = root.Remove(part)
				}
			}
		} else {
			cleanStalePartial(root, part, postInfo)
		}
		return nil

	default:
		return fmt.Errorf("portus: existing destination link count %d unsupported: %w", postNlink, os.ErrExist)
	}
}

func verifyPublishedSameInode(root *os.Root, name string, wantInfo os.FileInfo, wantSize int64) bool {
	entry, err := root.Lstat(name)
	if err != nil || !os.SameFile(wantInfo, entry) || !entry.Mode().IsRegular() || entry.Size() != wantSize {
		return false
	}
	uid, nlink, ok := statMeta(entry)
	return ok && uid == geteuid() && nlink == 1
}

func openDestination(dest string) (*os.Root, string, error) {
	name := filepath.Base(dest)
	if dest == "" || filepath.Clean(dest) != dest || name == "." || name == ".." ||
		name == string(filepath.Separator) || strings.HasPrefix(strings.ToLower(name), ".portus-") ||
		(!filepath.IsAbs(dest) && !filepath.IsLocal(dest)) {
		return nil, "", errors.New("portus: invalid destination")
	}
	dir, err := filepath.Abs(filepath.Dir(dest))
	if err != nil {
		return nil, "", err
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, "", err
	}
	// macOS places its standard temporary directories below /private.
	systemAlias := runtime.GOOS == "darwin" && real == "/private"+dir &&
		(strings.HasPrefix(dir+"/", "/tmp/") || strings.HasPrefix(dir+"/", "/var/"))
	if real != dir && !systemAlias {
		return nil, "", errors.New("portus: symlink in destination directory")
	}
	root, err := os.OpenRoot(real)
	return root, name, err
}
