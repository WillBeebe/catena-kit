//go:build unix

package legatus

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

func openRegularFile(path string, maxBytes int64) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := validateRegularMode(linfo.Mode()); err != nil {
		return nil, err
	}
	if linfo.Size() > maxBytes {
		return nil, &sizeLimitError{actual: linfo.Size(), limit: maxBytes}
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return nil, &unsafeFileError{reason: "refusing symlink: symbolic links are not allowed"}
		}
		return nil, err
	}
	defer f.Close()

	return readVerifiedRegular(f, linfo, maxBytes)
}

func openRegularInRoot(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	linfo, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if err := validateRegularMode(linfo.Mode()); err != nil {
		return nil, err
	}
	if linfo.Size() > maxBytes {
		return nil, &sizeLimitError{actual: linfo.Size(), limit: maxBytes}
	}

	// os.Root enforces no-follow containment within the scanned root; O_NONBLOCK
	// prevents blocking if the entry is raced and swapped with a FIFO.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return readVerifiedRegular(f, linfo, maxBytes)
}

func readVerifiedRegular(f *os.File, linfo fs.FileInfo, maxBytes int64) ([]byte, error) {
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := validateRegularMode(finfo.Mode()); err != nil {
		return nil, err
	}
	if !os.SameFile(linfo, finfo) {
		return nil, &unsafeFileError{reason: "file changed during open (TOCTOU mismatch)"}
	}
	if finfo.Size() > maxBytes {
		return nil, &sizeLimitError{actual: finfo.Size(), limit: maxBytes}
	}

	data, err := io.ReadAll(io.LimitReader(f, probeLimit(maxBytes)))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, &sizeLimitError{actual: int64(len(data)), limit: maxBytes}
	}
	return data, nil
}

func validateRegularMode(mode fs.FileMode) error {
	if mode&fs.ModeSymlink != 0 {
		return &unsafeFileError{reason: "refusing symlink: symbolic links are not allowed"}
	}
	if !mode.IsRegular() {
		return &unsafeFileError{reason: fmt.Sprintf("refusing non-regular file (%s)", describeFileMode(mode))}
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
