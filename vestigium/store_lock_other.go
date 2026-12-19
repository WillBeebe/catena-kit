//go:build !(darwin || linux || freebsd || netbsd || openbsd || dragonfly)

package vestigium

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const fallbackLockTimeout = 30 * time.Second

func lockGraphPath(path string) (func(), error) {
	lockPath, inProcessKey, err := graphLockPaths(path)
	if err != nil {
		return nil, err
	}

	unlockProc := lockInProcess(inProcessKey)
	if err := acquireExclusiveLockFile(lockPath, fallbackLockTimeout); err != nil {
		unlockProc()
		return nil, err
	}

	return func() {
		_ = os.Remove(lockPath)
		unlockProc()
	}, nil
}

func acquireExclusiveLockFile(lockPath string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	backoff := 2 * time.Millisecond
	const maxBackoff = 50 * time.Millisecond

	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("vestigium: create lock file: %w", err)
		}
		if info, lerr := os.Lstat(lockPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing to use symlink lock file %q", ErrInvalidInput, lockPath)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("vestigium: timed out waiting for lock file %q", lockPath)
		}
		time.Sleep(backoff)
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}
