package speculum

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	streamChunkSize = 64 * 1024
	emptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// FileDigest holds the streaming SHA-256 digest and byte size of a file.
type FileDigest struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ValidateSHA256 verifies that s is a canonical 64-character lowercase hex
// SHA-256 digest.
func ValidateSHA256(s string) error {
	if s == "" {
		return fmt.Errorf("%w: sha256 digest is empty", ErrMissingData)
	}
	if len(s) != 64 {
		return fmt.Errorf("%w: sha256 digest must be 64 lowercase hex characters, got length %d", ErrInvalidInput, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%w: sha256 digest must contain only lowercase hex characters", ErrInvalidInput)
		}
	}
	return nil
}

// HashReader streams r into SHA-256 and returns its digest and byte count.
func HashReader(r io.Reader) (FileDigest, error) {
	if r == nil {
		return FileDigest{}, fmt.Errorf("%w: nil reader", ErrMissingData)
	}
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return FileDigest{}, err
	}
	return FileDigest{
		SHA256: hex.EncodeToString(h.Sum(nil)),
		Size:   n,
	}, nil
}

// openRegularFileVerified opens path only if it is a regular file (never a
// symlink or directory) and verifies that the opened file descriptor refers to
// the exact same file identity returned by os.Lstat.
func openRegularFileVerified(path string) (*os.File, os.FileInfo, error) {
	if path == "" {
		return nil, nil, fmt.Errorf("%w: file path is required", ErrMissingData)
	}
	if strings.TrimSpace(path) == "" {
		return nil, nil, fmt.Errorf("%w: file path must not be blank", ErrInvalidInput)
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: file not found: %s", ErrMissingData, path)
		}
		return nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: %s is a symlink (refusing to follow symlinks)", ErrInvalidInput, path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidInput, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: opened %s is not a regular file", ErrInvalidInput, path)
	}
	if !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s changed between lstat and open", ErrInvalidInput, path)
	}
	return f, finfo, nil
}

// HashFile computes the streaming SHA-256 digest and byte length of a regular
// local file without loading the entire file into memory. Symlinks are rejected
// and the opened file identity is verified against os.Lstat.
func HashFile(path string) (FileDigest, error) {
	f, _, err := openRegularFileVerified(path)
	if err != nil {
		return FileDigest{}, err
	}
	defer f.Close()
	return HashReader(f)
}

// CompareFilesStreaming streams two regular files in fixed-size chunks,
// computing both SHA-256 digests, both sizes, byte equality, and the exact
// zero-based offset of the first differing byte when they differ. Symlinks are
// rejected and both opened file identities are verified against os.Lstat.
func CompareFilesStreaming(pathA, pathB string) (FileComparison, error) {
	fa, _, err := openRegularFileVerified(pathA)
	if err != nil {
		return FileComparison{}, err
	}
	defer fa.Close()

	fb, _, err := openRegularFileVerified(pathB)
	if err != nil {
		return FileComparison{}, err
	}
	defer fb.Close()

	ha := sha256.New()
	hb := sha256.New()
	bufA := make([]byte, streamChunkSize)
	bufB := make([]byte, streamChunkSize)

	var sizeA, sizeB int64
	var firstDiff *int64
	var offset int64

	for {
		nA, errA := readChunk(fa, bufA)
		if errA != nil {
			return FileComparison{}, errA
		}
		nB, errB := readChunk(fb, bufB)
		if errB != nil {
			return FileComparison{}, errB
		}
		if nA > 0 {
			ha.Write(bufA[:nA])
			sizeA += int64(nA)
		}
		if nB > 0 {
			hb.Write(bufB[:nB])
			sizeB += int64(nB)
		}
		if firstDiff == nil {
			minN := nA
			if nB < minN {
				minN = nB
			}
			for i := 0; i < minN; i++ {
				if bufA[i] != bufB[i] {
					d := offset + int64(i)
					firstDiff = &d
					break
				}
			}
			if firstDiff == nil && nA != nB {
				d := offset + int64(minN)
				firstDiff = &d
			}
		}
		if nA == 0 && nB == 0 {
			break
		}
		if nA < nB {
			offset += int64(nA)
		} else {
			offset += int64(nB)
		}
	}

	return FileComparison{
		PathA:           pathA,
		PathB:           pathB,
		ByteEqual:       firstDiff == nil && sizeA == sizeB,
		SizeA:           sizeA,
		SizeB:           sizeB,
		SHA256A:         hex.EncodeToString(ha.Sum(nil)),
		SHA256B:         hex.EncodeToString(hb.Sum(nil)),
		FirstDiffOffset: firstDiff,
	}, nil
}

// readChunk fills up to len(buf) bytes, returning (0, nil) at EOF.
func readChunk(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if errors.Is(err, io.EOF) {
		return 0, nil
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return n, nil
	}
	return n, err
}
