//go:build !darwin && !linux

package comlinkxfer

import "errors"

var errUnsupportedPlatform = errors.New("portus/comlinkxfer: staging requires Linux or macOS")

func stageArtifactFile(string, []byte) (string, int64, error) {
	return "", 0, errUnsupportedPlatform
}

func readStagedRange(string, string, int64, int64, int) ([]byte, bool, int64, error) {
	return nil, false, 0, errUnsupportedPlatform
}
