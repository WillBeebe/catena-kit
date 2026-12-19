//go:build darwin || linux

package grant

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openStoreReadOnly(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func createStoreTemp(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
}

func verifyStoreOwnerAndMode(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return errors.New("portus/grant: unable to verify store ownership")
	}
	if int(st.Uid) != os.Geteuid() {
		return errors.New("portus/grant: store file is not owned by current user")
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		return fmt.Errorf("portus/grant: store file mode %04o must be 0600", perm)
	}
	return nil
}

func syncDir(dir string) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	err = syscall.Fsync(fd)
	_ = syscall.Close(fd)
	return err
}
