//go:build darwin || linux

package portus

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// The lock belongs to the descriptor and drops automatically after a crash.
func lockPartial(root *os.Root, name string) (*os.File, error) {
	var f *os.File
	var err error
	for range 4 {
		f, err = root.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
		if !errors.Is(err, os.ErrNotExist) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	locked := false
	defer func() {
		if !locked {
			f.Close()
		}
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st := info.Sys().(*syscall.Stat_t)
	entry, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, entry) || info.Mode() != 0600 || st.Nlink != 1 || int(st.Uid) != geteuid() {
		return nil, errors.New("portus: unsafe partial file")
	}
	locked = true
	return f, nil
}

func openNoFollowNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func statMeta(info os.FileInfo) (uid int, nlink uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), uint64(st.Nlink), true
}

// cleanStalePartial removes a distinct-inode stale partial file only after
// acquiring a non-blocking exclusive flock and re-verifying ownership, mode,
// link count, and identity. If another transfer holds the lock, it is left
// untouched.
func cleanStalePartial(root *os.Root, part string, destInfo os.FileInfo) {
	entry, err := root.Lstat(part)
	if err != nil || !entry.Mode().IsRegular() || os.SameFile(destInfo, entry) {
		return
	}
	pf, err := root.OpenFile(part, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer pf.Close()
	if err := syscall.Flock(int(pf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return
	}
	pfInfo, err := pf.Stat()
	if err != nil {
		return
	}
	uid, nlink, ok := statMeta(pfInfo)
	if !ok || !pfInfo.Mode().IsRegular() || pfInfo.Mode().Perm() != 0600 || nlink != 1 || uid != geteuid() {
		return
	}
	curEntry, err := root.Lstat(part)
	if err != nil || !os.SameFile(pfInfo, curEntry) || os.SameFile(destInfo, pfInfo) {
		return
	}
	_ = root.Remove(part)
}

// EnsurePrivateDirNoSymlink ensures dir exists as a private (0700) directory
// without traversing any symlinks (aside from SIP-sealed Darwin /tmp and /var
// aliases), creating missing directories with 0700 permissions and tightening
// permissions via O_NOFOLLOW + Fchmod.
func EnsurePrivateDirNoSymlink(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("portus: directory path is required")
	}
	if strings.IndexByte(dir, 0) >= 0 {
		return "", errors.New("portus: directory path contains NUL")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	absDir = CanonicalizeDarwinAlias(filepath.Clean(absDir))
	if absDir == "/" {
		return "", errors.New("portus: directory path cannot be /")
	}
	if st, err := os.Lstat(absDir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return "", fmt.Errorf("portus: path %q must be a non-symlink directory", absDir)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		// Reject any symlinked existing ancestor before creating the leaf.
		probe := absDir
		for {
			parent := filepath.Dir(probe)
			if parent == probe {
				break
			}
			if pst, perr := os.Lstat(parent); perr == nil {
				if pst.Mode()&os.ModeSymlink != 0 || !pst.IsDir() {
					return "", fmt.Errorf("portus: ancestor %q must be a non-symlink directory", parent)
				}
			}
			probe = parent
		}
		if err := os.MkdirAll(absDir, 0o700); err != nil {
			return "", err
		}
	} else {
		return "", err
	}
	fd, err := syscall.Open(absDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("portus: open directory %q without following symlinks: %w", absDir, err)
	}
	var st syscall.Stat_t
	fstatErr := syscall.Fstat(fd, &st)
	var chmodErr error
	if fstatErr == nil {
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = syscall.Close(fd)
			return "", fmt.Errorf("portus: path %q must be a non-symlink directory", absDir)
		}
		chmodErr = syscall.Fchmod(fd, 0o700)
	}
	_ = syscall.Close(fd)
	if fstatErr != nil {
		return "", fstatErr
	}
	if chmodErr != nil {
		return "", chmodErr
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", err
	}
	if realDir != absDir {
		return "", fmt.Errorf("portus: directory %q traverses a symlink", absDir)
	}
	return realDir, nil
}

// EnsureRelSubdirNoSymlink walks and creates relDir beneath rootDir strictly via
// O_DIRECTORY|O_NOFOLLOW descriptors, setting each component to 0700.
func EnsureRelSubdirNoSymlink(rootDir, relDir string) error {
	realRoot, err := EnsurePrivateDirNoSymlink(rootDir)
	if err != nil {
		return err
	}
	curRoot, err := os.OpenRoot(realRoot)
	if err != nil {
		return err
	}
	defer func() {
		if curRoot != nil {
			_ = curRoot.Close()
		}
	}()
	for _, part := range strings.Split(filepath.ToSlash(relDir), "/") {
		if part == "" || part == "." || part == ".." || strings.IndexByte(part, 0) >= 0 {
			return fmt.Errorf("portus: invalid subdirectory component in %q", relDir)
		}
		info, err := curRoot.Lstat(part)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if mkErr := curRoot.Mkdir(part, 0o700); mkErr != nil {
				return mkErr
			}
		case err != nil:
			return err
		case info.Mode()&os.ModeSymlink != 0 || !info.IsDir():
			return fmt.Errorf("portus: output directory component %q is not a directory", part)
		}
		dirFile, err := curRoot.OpenFile(part, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		dfInfo, statErr := dirFile.Stat()
		if statErr == nil {
			_ = syscall.Fchmod(int(dirFile.Fd()), 0o700)
		}
		_ = dirFile.Close()
		if statErr != nil {
			return statErr
		}
		nextRoot, err := curRoot.OpenRoot(part)
		if err != nil {
			return err
		}
		dotInfo, err := nextRoot.Lstat(".")
		if err != nil || !os.SameFile(dfInfo, dotInfo) {
			_ = nextRoot.Close()
			return fmt.Errorf("portus: directory component %q changed during traversal", part)
		}
		_ = curRoot.Close()
		curRoot = nextRoot
	}
	return nil
}

// rejectDestSymlink opens realParent with O_DIRECTORY|O_NOFOLLOW and rejects
// an existing symlink at base.
func rejectDestSymlink(realParent, base, destPath string) error {
	root, err := os.OpenRoot(realParent)
	if err != nil {
		return fmt.Errorf("portus: open destination parent: %w", err)
	}
	defer root.Close()
	info, err := root.Lstat(base)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("portus: destination %q must not be a symlink", destPath)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("portus: stat destination %q: %w", destPath, err)
	}
	return nil
}

// ReadVerifiedRegularFile opens name inside a private symlink-free directory
// with O_NOFOLLOW|O_NONBLOCK, verifies it is a regular file of exact wantSize
// whose SHA-256 equals wantSHA256, and returns its bytes.
func ReadVerifiedRegularFile(dir, name, wantSHA256 string, wantSize int64) ([]byte, error) {
	if !IsStrictLowerHex64(wantSHA256) || wantSize < 0 {
		return nil, fmt.Errorf("portus: invalid artifact digest/size (%q, %d)", wantSHA256, wantSize)
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`+"\x00") {
		return nil, fmt.Errorf("portus: invalid artifact filename %q", name)
	}
	realDir, err := EnsurePrivateDirNoSymlink(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(realDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	entry, err := root.Lstat(name)
	if err != nil || !os.SameFile(st, entry) || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("portus: %q is not a regular file", name)
	}
	if st.Size() != wantSize {
		return nil, fmt.Errorf("portus: %q size %d != expected %d", name, st.Size(), wantSize)
	}
	buf := make([]byte, wantSize)
	if wantSize > 0 {
		if _, err := io.ReadFull(f, buf); err != nil {
			return nil, fmt.Errorf("portus: read %q: %w", name, err)
		}
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return nil, fmt.Errorf("portus: %q changed during read", name)
	}
	post, err := f.Stat()
	if err != nil || !os.SameFile(st, post) || !post.Mode().IsRegular() || post.Size() != wantSize {
		return nil, fmt.Errorf("portus: %q changed during read", name)
	}
	sum := sha256.Sum256(buf)
	if got := hex.EncodeToString(sum[:]); !DigestEqual(got, wantSHA256) {
		return nil, fmt.Errorf("%w: %q sha256 mismatch (got %s, want %s)", ErrIntegrity, name, got, wantSHA256)
	}
	return buf, nil
}
