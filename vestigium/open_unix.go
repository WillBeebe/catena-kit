//go:build unix

package vestigium

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const maxAtomicRenameRetries = 8

// openVerifiedRegularFile opens path confined inside its parent directory via
// os.OpenRoot, rejecting symlinks and non-regular files (e.g. FIFOs/devices)
// with root.Lstat + O_NOFOLLOW + O_NONBLOCK, verifying file identity with
// os.SameFile (handling concurrent atomic Save/Update renames cleanly without
// ever accepting a symlink or mismatched FD), and enforcing maxBytes.
func openVerifiedRegularFile(path string, maxBytes int64) (*os.File, func(), error) {
	dir, base, err := splitTargetPath(path)
	if err != nil {
		return nil, nil, err
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, normalizeOpenRootErr(path, err)
	}

	for attempt := 0; attempt < maxAtomicRenameRetries; attempt++ {
		linfo, err := root.Lstat(base)
		if err != nil {
			_ = root.Close()
			return nil, nil, err
		}
		if err := validateRegularMode(path, linfo.Mode()); err != nil {
			_ = root.Close()
			return nil, nil, err
		}
		if linfo.Size() > maxBytes {
			_ = root.Close()
			return nil, nil, fmt.Errorf("%w: %q is %d bytes (limit %d bytes)", ErrFileTooLarge, path, linfo.Size(), maxBytes)
		}

		// os.Root confines opens to dir with O_NOFOLLOW per component; O_NONBLOCK
		// ensures a raced FIFO swap fails immediately instead of hanging.
		f, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			_ = root.Close()
			if errors.Is(err, syscall.ELOOP) {
				return nil, nil, fmt.Errorf("%w: refusing to follow symlink %q", ErrInvalidInput, path)
			}
			return nil, nil, err
		}

		finfo, err := f.Stat()
		if err != nil {
			_ = f.Close()
			_ = root.Close()
			return nil, nil, err
		}
		if err := verifyOpenedRegular(path, linfo, finfo, maxBytes); err == nil {
			return f, func() {
				_ = f.Close()
				_ = root.Close()
			}, nil
		} else if !errors.Is(err, errSameFileMismatch) {
			_ = f.Close()
			_ = root.Close()
			return nil, nil, err
		}

		// Handle benign concurrent atomic Save/Update rename by confirming the
		// opened regular FD matches a fresh non-symlink Lstat of base.
		linfoAfter, lerr := root.Lstat(base)
		if lerr != nil {
			_ = f.Close()
			_ = root.Close()
			return nil, nil, lerr
		}
		if err := validateRegularMode(path, linfoAfter.Mode()); err != nil {
			_ = f.Close()
			_ = root.Close()
			return nil, nil, err
		}
		if err := verifyOpenedRegular(path, linfoAfter, finfo, maxBytes); err == nil {
			return f, func() {
				_ = f.Close()
				_ = root.Close()
			}, nil
		} else if !errors.Is(err, errSameFileMismatch) {
			_ = f.Close()
			_ = root.Close()
			return nil, nil, err
		}
		_ = f.Close()
	}

	_ = root.Close()
	return nil, nil, fmt.Errorf("%w: file %q changed during open (TOCTOU mismatch)", ErrInvalidInput, path)
}
