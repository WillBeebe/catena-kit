//go:build !darwin && !linux

package portus

import (
	"errors"
	"os"
)

var errUnsupportedPlatform = errors.New("portus: transfer requires Linux or macOS")

func lockPartial(*os.Root, string) (*os.File, error) {
	return nil, errUnsupportedPlatform
}

func openNoFollowNonBlock(*os.Root, string) (*os.File, error) {
	return nil, errUnsupportedPlatform
}

func statMeta(os.FileInfo) (int, uint64, bool) {
	return 0, 0, false
}

func cleanStalePartial(*os.Root, string, os.FileInfo) {}

// EnsurePrivateDirNoSymlink requires Linux or macOS.
func EnsurePrivateDirNoSymlink(string) (string, error) {
	return "", errUnsupportedPlatform
}

// EnsureRelSubdirNoSymlink requires Linux or macOS.
func EnsureRelSubdirNoSymlink(string, string) error {
	return errUnsupportedPlatform
}

func rejectDestSymlink(string, string, string) error {
	return errUnsupportedPlatform
}

// ReadVerifiedRegularFile requires Linux or macOS.
func ReadVerifiedRegularFile(string, string, string, int64) ([]byte, error) {
	return nil, errUnsupportedPlatform
}
