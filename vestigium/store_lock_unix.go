//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package vestigium

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func lockGraphPath(path string) (func(), error) {
	lockPath, inProcessKey, err := graphLockPaths(path)
	if err != nil {
		return nil, err
	}

	unlockProc := lockInProcess(inProcessKey)
	f, err := acquireFileLock(lockPath)
	if err != nil {
		unlockProc()
		return nil, err
	}

	return func() {
		releaseFileLock(lockPath, f)
		unlockProc()
	}, nil
}

func acquireFileLock(lockPath string) (*os.File, error) {
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			if info, lerr := os.Lstat(lockPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: refusing to use symlink lock file %q", ErrInvalidInput, lockPath)
			}
			return nil, fmt.Errorf("vestigium: open lock file: %w", err)
		}

		fiFD, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("vestigium: stat lock file: %w", err)
		}
		if !fiFD.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("%w: lock path %q is not a regular file", ErrInvalidInput, lockPath)
		}

		if err := flockExclusive(int(f.Fd())); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("vestigium: acquire file lock: %w", err)
		}

		fiPath, err := os.Lstat(lockPath)
		if err != nil {
			_ = f.Close()
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("vestigium: verify lock file: %w", err)
		}
		if fiPath.Mode()&os.ModeSymlink != 0 {
			_ = f.Close()
			return nil, fmt.Errorf("%w: refusing to use symlink lock file %q", ErrInvalidInput, lockPath)
		}
		if os.SameFile(fiFD, fiPath) {
			return f, nil
		}
		_ = f.Close()
	}
}

func flockExclusive(fd int) error {
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func releaseFileLock(lockPath string, f *os.File) {
	if f == nil {
		return
	}
	if fiFD, err := f.Stat(); err == nil {
		if fiPath, err := os.Lstat(lockPath); err == nil && fiPath.Mode()&os.ModeSymlink == 0 && os.SameFile(fiFD, fiPath) {
			_ = os.Remove(lockPath)
		}
	}
	_ = f.Close()
}
