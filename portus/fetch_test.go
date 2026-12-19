//go:build darwin || linux

package portus

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func evalTempDir(t *testing.T) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks(TempDir): %v", err)
	}
	return real
}

func makePayload(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func sliceFetcher(data []byte, record func(off int64, length int)) FetchFunc {
	return func(_ context.Context, offset int64, length int) ([]byte, bool, int64, error) {
		if record != nil {
			record(offset, length)
		}
		total := int64(len(data))
		if offset < 0 || offset > total {
			return nil, false, total, errors.New("offset out of range")
		}
		end := min(offset+int64(length), total)
		chunk := append([]byte(nil), data[offset:end]...)
		return chunk, end == total, total, nil
	}
}

func sliceTransport(data []byte, record func(RangeRequest)) RangeTransport {
	return RangeTransportFunc(func(_ context.Context, req RangeRequest) (RangeResponse, error) {
		if record != nil {
			record(req)
		}
		total := int64(len(data))
		if req.Offset < 0 || req.Offset > total {
			return RangeResponse{}, errors.New("offset out of range")
		}
		end := min(req.Offset+int64(req.Length), total)
		return RangeResponse{
			Data:      append([]byte(nil), data[req.Offset:end]...),
			EOF:       end == total,
			TotalSize: total,
		}, nil
	})
}

func TestReaderAt_BoundsAndErrors(t *testing.T) {
	ctx := context.Background()
	data := makePayload(t, 100)

	if _, err := NewReaderAt(ctx, nil, 10, 8); err == nil {
		t.Fatal("expected error for nil fetch")
	}
	if _, err := NewReaderAt(ctx, sliceFetcher(data, nil), -1, 8); err == nil {
		t.Fatal("expected error for negative totalSize")
	}
	if _, err := NewReaderAt(ctx, sliceFetcher(data, nil), 100, -1); err == nil {
		t.Fatal("expected error for negative chunkSize")
	}
	if _, err := NewReaderAt(ctx, sliceFetcher(data, nil), 100, MaxChunkBytes+1); err == nil {
		t.Fatal("expected error for chunkSize > MaxChunkBytes")
	}

	var zero ReaderAt
	if _, err := zero.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatal("expected error on uninitialized ReaderAt")
	}

	var calls []int
	r, err := NewReaderAt(nil, sliceFetcher(data, func(_ int64, length int) {
		calls = append(calls, length)
	}), int64(len(data)), 16)
	if err != nil {
		t.Fatalf("NewReaderAt: %v", err)
	}
	if r.Size() != 100 {
		t.Fatalf("Size() = %d, want 100", r.Size())
	}
	if _, err := r.ReadAt(make([]byte, 4), -1); err == nil {
		t.Fatal("expected error for negative offset")
	}
	if n, err := r.ReadAt(make([]byte, 4), 100); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt(at EOF) = (%d, %v), want (0, io.EOF)", n, err)
	}
	if n, err := r.ReadAt(nil, 0); n != 0 || err != nil {
		t.Fatalf("ReadAt(empty) = (%d, %v), want (0, nil)", n, err)
	}

	buf := make([]byte, 40)
	n, err := r.ReadAt(buf, 10)
	if err != nil || n != 40 || !bytes.Equal(buf, data[10:50]) {
		t.Fatalf("ReadAt(mid) = (%d, %v)", n, err)
	}
	for _, length := range calls {
		if length <= 0 || length > 16 {
			t.Fatalf("observed out-of-bound request length %d", length)
		}
	}

	// Zero-byte chunk without EOF errors instead of stalling.
	stallReader, _ := NewReaderAt(ctx, func(context.Context, int64, int) ([]byte, bool, int64, error) {
		return nil, false, 10, nil
	}, 10, 8)
	if _, err := stallReader.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatal("expected error for empty non-EOF chunk")
	}

	// Premature EOF rejected.
	prematureReader, _ := NewReaderAt(ctx, func(context.Context, int64, int) ([]byte, bool, int64, error) {
		return []byte("ab"), true, 10, nil
	}, 10, 8)
	if _, err := prematureReader.ReadAt(make([]byte, 4), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("premature EOF = %v, want io.ErrUnexpectedEOF", err)
	}

	// Oversized chunk rejected.
	overReader, _ := NewReaderAt(ctx, func(_ context.Context, _ int64, length int) ([]byte, bool, int64, error) {
		return make([]byte, length+1), false, 20, nil
	}, 20, 4)
	if _, err := overReader.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatal("expected error for oversized chunk")
	}

	// TotalSize drift rejected.
	driftReader, _ := NewReaderAt(ctx, func(context.Context, int64, int) ([]byte, bool, int64, error) {
		return []byte("abcd"), false, 99, nil
	}, 20, 4)
	if _, err := driftReader.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatal("expected error for totalSize mismatch")
	}
}

func TestReaderAt_ConcurrentRace(t *testing.T) {
	data := makePayload(t, 4096)
	r, err := NewReaderAt(context.Background(), sliceFetcher(data, nil), int64(len(data)), 64)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			off := int64(id * 256)
			buf := make([]byte, 512)
			n, rErr := r.ReadAt(buf, off)
			if rErr != nil || n != len(buf) || !bytes.Equal(buf, data[off:off+int64(len(buf))]) {
				t.Errorf("goroutine %d ReadAt = (%d, %v)", id, n, rErr)
			}
		}(g)
	}
	wg.Wait()
}

func TestReceiveAndReceiveRange_FullResumeAndRecovery(t *testing.T) {
	ctx := context.Background()
	root := evalTempDir(t)

	payload := makePayload(t, 70<<10)
	digest := sha256Hex(payload)
	dest := filepath.Join(root, "sub", "artifact.bin")
	res, err := Receive(ctx, sliceFetcher(payload, nil), dest, digest, int64(len(payload)), 0, Options{})
	if err != nil || res.ResumedBytes != 0 || res.AlreadyPublished || res.SHA256 != digest {
		t.Fatalf("Receive(full): %+v, %v", res, err)
	}
	got, err := ReadVerifiedRegularFile(filepath.Dir(dest), filepath.Base(dest), digest, int64(len(payload)))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("ReadVerifiedRegularFile: err=%v len=%d", err, len(got))
	}
	dirInfo, err := os.Stat(filepath.Dir(dest))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("parent mode = %v err=%v, want 0700", dirInfo.Mode().Perm(), err)
	}

	// RangeTransport resume + Nlink==2 post-link recovery through ReceiveRange.
	rangeDest := filepath.Join(root, "range", "artifact.bin")
	a := Approval{SHA256: digest, Size: int64(len(payload))}
	const splitAt = 40 << 10
	if _, err := ReceiveRange(ctx, sliceTransport(payload, nil), rangeDest, a, 16<<10, Options{MaxBytes: splitAt}); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("first ReceiveRange = %v, want ErrInterrupted", err)
	}
	var reqs []RangeRequest
	res2, err := ReceiveRange(ctx, sliceTransport(payload, func(req RangeRequest) {
		reqs = append(reqs, req)
	}), rangeDest, a, 16<<10, Options{})
	if err != nil || res2.ResumedBytes != splitAt || res2.SHA256 != digest {
		t.Fatalf("second ReceiveRange: %+v, %v", res2, err)
	}
	for _, req := range reqs {
		if req.Offset < splitAt || req.SHA256 != digest || req.Size != int64(len(payload)) {
			t.Fatalf("unexpected RangeRequest: %+v", req)
		}
	}

	// Simulate post-link crash on rangeDest (Nlink==2) and recover via ReceiveRange without calling transport.
	part := partNameFor(rangeDest, a)
	if err := os.Link(rangeDest, part); err != nil {
		t.Fatal(err)
	}
	var transportCalled atomic.Bool
	recRes, err := ReceiveRange(ctx, sliceTransport(payload, func(RangeRequest) {
		transportCalled.Store(true)
	}), rangeDest, a, 16<<10, Options{})
	if err != nil || !recRes.AlreadyPublished || recRes.SHA256 != digest {
		t.Fatalf("ReceiveRange Nlink==2 recovery: %+v, %v", recRes, err)
	}
	if transportCalled.Load() {
		t.Fatal("transport called during Nlink==2 crash recovery")
	}
	absent(t, part)
	if nlinkOf(t, rangeDest) != 1 {
		t.Fatalf("rangeDest nlink = %d, want 1", nlinkOf(t, rangeDest))
	}
}

func TestReceive_SecurityAndHardeningHelpers(t *testing.T) {
	ctx := context.Background()
	root := evalTempDir(t)
	payload := makePayload(t, 32<<10)
	digest := sha256Hex(payload)

	// Pre-existing different file untouched and returns os.ErrExist.
	existing := filepath.Join(root, "existing.bin")
	sentinel := []byte("keep-me-intact")
	if err := os.WriteFile(existing, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	var fetchCalled atomic.Bool
	if _, err := Receive(ctx, sliceFetcher(payload, func(int64, int) { fetchCalled.Store(true) }), existing, digest, int64(len(payload)), 8<<10, Options{}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("pre-existing Receive = %v, want os.ErrExist", err)
	}
	if fetchCalled.Load() {
		t.Fatal("fetch should not be called when destination exists")
	}

	// Invalid digests and unsafe paths.
	for _, bad := range []string{"", "abc", strings.ToUpper(digest), strings.Repeat("g", 64)} {
		if _, err := Receive(ctx, sliceFetcher(payload, nil), filepath.Join(root, "bad-sha"), bad, int64(len(payload)), 8<<10, Options{}); err == nil {
			t.Fatalf("accepted invalid sha256 %q", bad)
		}
	}
	for _, badPath := range []string{
		"",
		filepath.Join(root, ".portus-reserved"),
		root + "/../escape",
		filepath.Join(root, "has\x00nul"),
		root + "/",
	} {
		if _, err := Receive(ctx, sliceFetcher(payload, nil), badPath, digest, int64(len(payload)), 8<<10, Options{}); err == nil {
			t.Fatalf("accepted unsafe destPath %q", badPath)
		}
	}

	// Symlink parent and symlink leaf rejected.
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Receive(ctx, sliceFetcher(payload, nil), filepath.Join(linkDir, "out.bin"), digest, int64(len(payload)), 8<<10, Options{}); err == nil {
		t.Fatal("accepted symlink parent directory")
	}
	target := filepath.Join(realDir, "target.bin")
	if err := os.WriteFile(target, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	linkLeaf := filepath.Join(realDir, "leaf-link.bin")
	if err := os.Symlink(target, linkLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := Receive(ctx, sliceFetcher(payload, nil), linkLeaf, digest, int64(len(payload)), 8<<10, Options{}); err == nil {
		t.Fatal("accepted symlink destination leaf")
	}
	if _, err := ReadVerifiedRegularFile(realDir, "leaf-link.bin", sha256Hex(sentinel), int64(len(sentinel))); err == nil {
		t.Fatal("ReadVerifiedRegularFile followed symlink")
	}

	// EnsureRelSubdirNoSymlink creates 0700 dirs and rejects symlink components.
	if err := EnsureRelSubdirNoSymlink(root, "a/b"); err != nil {
		t.Fatalf("EnsureRelSubdirNoSymlink: %v", err)
	}
	if info, err := os.Stat(filepath.Join(root, "a", "b")); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("subdir mode = %v, err=%v", info.Mode().Perm(), err)
	}
	if err := EnsureRelSubdirNoSymlink(root, "link/sub"); err == nil {
		t.Fatal("EnsureRelSubdirNoSymlink accepted symlink component")
	}

	// CanonicalizeDarwinAliasForOS.
	if got := CanonicalizeDarwinAliasForOS("darwin", "/var/folders/x"); got != "/private/var/folders/x" {
		t.Fatalf("darwin /var = %q", got)
	}
	if got := CanonicalizeDarwinAliasForOS("darwin", "/tmp/x"); got != "/private/tmp/x" {
		t.Fatalf("darwin /tmp = %q", got)
	}
	if got := CanonicalizeDarwinAliasForOS("linux", "/tmp/x"); got != "/tmp/x" {
		t.Fatalf("linux /tmp = %q", got)
	}
}
