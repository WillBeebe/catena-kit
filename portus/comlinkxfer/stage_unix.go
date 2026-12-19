//go:build darwin || linux

package comlinkxfer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/WillBeebe/catena-kit/portus"
)

func stageArtifactFile(stageDir string, data []byte) (string, int64, error) {
	realDir, err := portus.EnsurePrivateDirNoSymlink(stageDir)
	if err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	size := int64(len(data))

	root, err := os.OpenRoot(realDir)
	if err != nil {
		return "", 0, err
	}
	defer root.Close()

	if info, err := root.Lstat(shaHex); err == nil {
		if !info.Mode().IsRegular() {
			return "", 0, fmt.Errorf("portus/comlinkxfer: staged artifact %s is not a regular file", shaHex)
		}
		if _, err := portus.ReadVerifiedRegularFile(realDir, shaHex, shaHex, size); err != nil {
			return "", 0, err
		}
		return shaHex, size, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", 0, err
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", 0, err
	}
	tmpName := ".stage-" + shaHex[:12] + "-" + hex.EncodeToString(nonce[:])
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = root.Remove(tmpName) }()

	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return "", 0, err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	if err := root.Link(tmpName, shaHex); err != nil {
		if errors.Is(err, os.ErrExist) {
			if _, vErr := portus.ReadVerifiedRegularFile(realDir, shaHex, shaHex, size); vErr != nil {
				return "", 0, vErr
			}
			return shaHex, size, nil
		}
		return "", 0, err
	}
	return shaHex, size, nil
}

func readStagedRange(stageDir, shaHex string, expectedSize, offset int64, length int) ([]byte, bool, int64, error) {
	if !portus.IsStrictLowerHex64(shaHex) || expectedSize < 0 || offset < 0 || length <= 0 || offset > expectedSize {
		return nil, false, 0, ErrBadFrame
	}
	realDir, err := portus.EnsurePrivateDirNoSymlink(stageDir)
	if err != nil {
		return nil, false, 0, err
	}
	root, err := os.OpenRoot(realDir)
	if err != nil {
		return nil, false, 0, err
	}
	defer root.Close()

	f, err := root.OpenFile(shaHex, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, false, 0, err
	}
	entry, err := root.Lstat(shaHex)
	if err != nil || !os.SameFile(info, entry) || !info.Mode().IsRegular() {
		return nil, false, 0, errors.New("portus/comlinkxfer: staged artifact is not a regular file")
	}
	if info.Size() != expectedSize {
		return nil, false, 0, fmt.Errorf("portus/comlinkxfer: staged size %d != grant size %d", info.Size(), expectedSize)
	}
	avail := min(int64(length), expectedSize-offset)
	buf := make([]byte, avail)
	if avail > 0 {
		n, rErr := f.ReadAt(buf, offset)
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return nil, false, 0, rErr
		}
		if int64(n) != avail {
			return nil, false, 0, io.ErrUnexpectedEOF
		}
	}
	post, err := f.Stat()
	if err != nil || !os.SameFile(info, post) || !post.Mode().IsRegular() || post.Size() != expectedSize {
		return nil, false, 0, errors.New("portus/comlinkxfer: staged artifact changed during read")
	}
	return buf, offset+avail == expectedSize, expectedSize, nil
}
