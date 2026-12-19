//go:build !darwin && !linux

package grant

import (
	"errors"
	"os"
)

var errUnsupported = errors.New("portus/grant: durable GrantStore requires Linux or macOS")

func openStoreReadOnly(*os.Root, string) (*os.File, error) { return nil, errUnsupported }
func createStoreTemp(*os.Root, string) (*os.File, error)   { return nil, errUnsupported }
func verifyStoreOwnerAndMode(os.FileInfo) error            { return errUnsupported }
func syncDir(string) error                                 { return errUnsupported }
