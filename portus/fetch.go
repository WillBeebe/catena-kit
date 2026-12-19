package portus

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultChunkBytes is the default per-request fetch size when callers omit chunkSize (0).
	DefaultChunkBytes = 24 << 10
	// MaxChunkBytes is the upper bound on chunkSize enforced by ReaderAt (matching portus's 256 KiB buffer).
	MaxChunkBytes = 256 << 10
)

// FetchFunc retrieves a contiguous artifact byte range starting at offset of at
// most length bytes. Implementations must report the artifact's full totalSize
// on every successful response so ReaderAt can detect size drift fail-closed.
type FetchFunc func(ctx context.Context, offset int64, length int) (data []byte, eof bool, totalSize int64, err error)

// RangeRequest identifies one bounded byte-range fetch for an approved artifact.
type RangeRequest struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Offset int64  `json:"offset"`
	Length int    `json:"length"`
}

// RangeResponse carries one bounded byte range and authoritative total size.
type RangeResponse struct {
	Data      []byte `json:"data,omitempty"`
	EOF       bool   `json:"eof,omitempty"`
	TotalSize int64  `json:"total_size"`
}

// RangeTransport fetches bounded artifact byte ranges for a pinned approval.
type RangeTransport interface {
	FetchRange(ctx context.Context, req RangeRequest) (RangeResponse, error)
}

// RangeTransportFunc adapts a function into a RangeTransport.
type RangeTransportFunc func(ctx context.Context, req RangeRequest) (RangeResponse, error)

// FetchRange calls f(ctx, req).
func (f RangeTransportFunc) FetchRange(ctx context.Context, req RangeRequest) (RangeResponse, error) {
	return f(ctx, req)
}

// ReaderAt adapts a FetchFunc into a bounded io.ReaderAt that also implements
// Size() int64 so Transfer performs exact-length verification before touching disk.
type ReaderAt struct {
	ctx       context.Context
	fetch     FetchFunc
	totalSize int64
	chunkSize int
}

// NewReaderAt validates invariants and constructs a bounded ReaderAt over fetch.
// When chunkSize is 0, DefaultChunkBytes is used. Negative chunkSize values or
// values exceeding MaxChunkBytes are rejected.
func NewReaderAt(ctx context.Context, fetch FetchFunc, totalSize int64, chunkSize int) (*ReaderAt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if fetch == nil {
		return nil, errors.New("portus: fetch function is required")
	}
	if totalSize < 0 {
		return nil, fmt.Errorf("portus: negative total size %d", totalSize)
	}
	if chunkSize == 0 {
		chunkSize = DefaultChunkBytes
	}
	if chunkSize < 0 || chunkSize > MaxChunkBytes {
		return nil, fmt.Errorf("portus: chunk size %d out of range [1, %d]", chunkSize, MaxChunkBytes)
	}
	return &ReaderAt{
		ctx:       ctx,
		fetch:     fetch,
		totalSize: totalSize,
		chunkSize: chunkSize,
	}, nil
}

// NewRangeReaderAt adapts a RangeTransport for approved into a bounded ReaderAt.
func NewRangeReaderAt(ctx context.Context, transport RangeTransport, approved Approval, chunkSize int) (*ReaderAt, error) {
	if transport == nil {
		return nil, errors.New("portus: range transport is required")
	}
	if !IsStrictLowerHex64(approved.SHA256) {
		return nil, fmt.Errorf("portus: invalid sha256 %q (want 64 lowercase hex)", approved.SHA256)
	}
	if approved.Size < 0 {
		return nil, fmt.Errorf("portus: negative total size %d", approved.Size)
	}
	fetch := func(fctx context.Context, offset int64, length int) ([]byte, bool, int64, error) {
		resp, err := transport.FetchRange(fctx, RangeRequest{
			SHA256: approved.SHA256,
			Size:   approved.Size,
			Offset: offset,
			Length: length,
		})
		if err != nil {
			return nil, false, 0, err
		}
		return resp.Data, resp.EOF, resp.TotalSize, nil
	}
	return NewReaderAt(ctx, fetch, approved.Size, chunkSize)
}

// Size returns the expected exact artifact size in bytes for Transfer.
func (r *ReaderAt) Size() int64 {
	if r == nil {
		return 0
	}
	return r.totalSize
}

// ReadAt fills p starting at off by issuing bounded FetchFunc calls. It rejects
// negative offsets, returns io.EOF when off >= totalSize, rejects totalSize
// mismatches, oversized chunks, premature EOFs, and zero-byte responses without
// error (preventing short-read stalls).
func (r *ReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if r == nil || r.fetch == nil {
		return 0, errors.New("portus: reader is not initialized")
	}
	if r.totalSize < 0 {
		return 0, fmt.Errorf("portus: negative total size %d", r.totalSize)
	}
	if r.chunkSize <= 0 || r.chunkSize > MaxChunkBytes {
		return 0, fmt.Errorf("portus: chunk size %d out of range [1, %d]", r.chunkSize, MaxChunkBytes)
	}
	if off < 0 {
		return 0, errors.New("portus: negative read offset")
	}
	if off >= r.totalSize {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	filled := 0
	for filled < len(p) && off+int64(filled) < r.totalSize {
		if err := ctx.Err(); err != nil {
			return filled, err
		}
		curOff := off + int64(filled)
		want := int(min(int64(len(p)-filled), int64(r.chunkSize), r.totalSize-curOff))
		data, eof, respTotal, err := r.fetch(ctx, curOff, want)
		if err != nil {
			return filled, err
		}
		if respTotal != r.totalSize {
			return filled, fmt.Errorf("portus: artifact size mismatch: got %d, want %d", respTotal, r.totalSize)
		}
		if len(data) > want {
			return filled, fmt.Errorf("portus: chunk exceeded requested length %d (got %d)", want, len(data))
		}
		if len(data) == 0 {
			if eof {
				return filled, io.ErrUnexpectedEOF
			}
			return filled, fmt.Errorf("portus: empty chunk without EOF at offset %d", curOff)
		}
		copy(p[filled:], data)
		filled += len(data)
		if eof && off+int64(filled) < r.totalSize {
			return filled, io.ErrUnexpectedEOF
		}
	}
	if filled < len(p) {
		return filled, io.EOF
	}
	return filled, nil
}

// Receive downloads, verifies, and atomically publishes an artifact to destPath
// via Transfer. It validates sha256Hex as strict lowercase 64-char hex,
// validates destPath, enforces a private (0700) symlink-free parent directory
// using O_NOFOLLOW, rejects an existing symlink at destPath, and preserves
// Transfer's fail-closed and post-link crash recovery semantics.
func Receive(ctx context.Context, fetch FetchFunc, destPath, sha256Hex string, totalSize int64, chunkSize int, opts Options) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !IsStrictLowerHex64(sha256Hex) {
		return Result{}, fmt.Errorf("portus: invalid sha256 %q (want 64 lowercase hex)", sha256Hex)
	}
	if err := ValidateDestFilePath(destPath); err != nil {
		return Result{}, err
	}
	reader, err := NewReaderAt(ctx, fetch, totalSize, chunkSize)
	if err != nil {
		return Result{}, err
	}
	return receiveWithReader(ctx, reader, destPath, Approval{SHA256: sha256Hex, Size: totalSize}, opts)
}

// ReceiveRange downloads, verifies, and atomically publishes an approved
// artifact from transport to destPath using the same path/symlink hardening
// and crash recovery guarantees as Receive.
func ReceiveRange(ctx context.Context, transport RangeTransport, destPath string, approved Approval, chunkSize int, opts Options) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateDestFilePath(destPath); err != nil {
		return Result{}, err
	}
	reader, err := NewRangeReaderAt(ctx, transport, approved, chunkSize)
	if err != nil {
		return Result{}, err
	}
	return receiveWithReader(ctx, reader, destPath, approved, opts)
}

func receiveWithReader(ctx context.Context, reader *ReaderAt, destPath string, approved Approval, opts Options) (Result, error) {
	realParent, err := EnsurePrivateDirNoSymlink(filepath.Dir(destPath))
	if err != nil {
		return Result{}, err
	}
	base := filepath.Base(destPath)
	if err := rejectDestSymlink(realParent, base, destPath); err != nil {
		return Result{}, err
	}
	finalDest := filepath.Join(realParent, base)
	return Transfer(ctx, reader, finalDest, approved, opts)
}

// IsStrictLowerHex64 reports whether s is exactly 64 lowercase hexadecimal ASCII characters.
func IsStrictLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// DigestEqual performs a constant-time equality check on two digest strings.
func DigestEqual(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ValidateDestFilePath checks that destPath is a clean, UTF-8, forward-slash
// file path with no control characters, NUL bytes, '..' segments, or reserved
// '.portus-' filename prefix.
func ValidateDestFilePath(destPath string) error {
	if strings.TrimSpace(destPath) == "" {
		return errors.New("portus: destination path is required")
	}
	if !utf8.ValidString(destPath) {
		return errors.New("portus: destination path contains invalid UTF-8")
	}
	for _, r := range destPath {
		if r == 0 || unicode.IsControl(r) {
			return errors.New("portus: destination path contains control characters")
		}
	}
	if strings.ContainsRune(destPath, '\\') {
		return fmt.Errorf("portus: destination path %q must use forward slashes", destPath)
	}
	if strings.HasSuffix(destPath, "/") {
		return fmt.Errorf("portus: destination path %q must name a file", destPath)
	}
	for _, seg := range strings.Split(destPath, "/") {
		if seg == ".." {
			return fmt.Errorf("portus: destination path %q must not contain '..' segments", destPath)
		}
	}
	clean := filepath.Clean(destPath)
	if clean != destPath || clean == "/" || clean == "." {
		return fmt.Errorf("portus: destination path %q must be clean", destPath)
	}
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(strings.ToLower(base), ".portus-") {
		return fmt.Errorf("portus: destination filename %q is invalid", base)
	}
	return nil
}

// CanonicalizeDarwinAlias translates only the two SIP-sealed macOS root aliases
// (/var -> /private/var and /tmp -> /private/tmp) returned by os.TempDir() and
// t.TempDir() so user-controlled symlinks remain strictly rejected.
func CanonicalizeDarwinAlias(p string) string {
	return CanonicalizeDarwinAliasForOS(runtime.GOOS, p)
}

// CanonicalizeDarwinAliasForOS applies CanonicalizeDarwinAlias for the specified GOOS.
func CanonicalizeDarwinAliasForOS(goos, p string) string {
	if goos == "darwin" {
		if p == "/var" || strings.HasPrefix(p, "/var/") ||
			p == "/tmp" || strings.HasPrefix(p, "/tmp/") {
			return "/private" + p
		}
	}
	return p
}
