//go:build darwin || linux

package portus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

func approve(data []byte) Approval {
	return Approval{SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Size: int64(len(data))}
}

type readerAt func([]byte, int64) (int, error)

func (f readerAt) ReadAt(buf []byte, off int64) (int, error) { return f(buf, off) }

func partialFile(t *testing.T, dest string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(filepath.Dir(dest), ".portus-*.part"))
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one partial file, got %v, %v", files, err)
	}
	return files[0]
}

func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be absent, got %v", path, err)
	}
}

func TestResumeBoundedTransfer(t *testing.T) {
	data := bytes.Repeat([]byte("new artifact, same approval\n"), 100_000)
	dest := filepath.Join(t.TempDir(), "output.bin")
	approval := approve(data)
	next := int64(0)
	source := readerAt(func(p []byte, off int64) (int, error) {
		if off != next || len(p) > bufferSize || off+int64(len(p)) > approval.Size {
			t.Fatalf("unexpected read at %d for %d bytes, want offset %d", off, len(p), next)
		}
		next += int64(len(p))
		return copy(p, data[off:]), nil
	})
	const budget = 600_001
	for next < approval.Size {
		start := next
		got, err := Transfer(t.Context(), source, dest, approval, Options{MaxBytes: budget})
		if got.ResumedBytes != start || got.WrittenBytes != min(budget, approval.Size-start) {
			t.Fatalf("incorrect progress: %+v", got)
		}
		if next < approval.Size {
			if !errors.Is(err, ErrInterrupted) || got.SHA256 != "" {
				t.Fatalf("interrupted: %+v, %v", got, err)
			}
			absent(t, dest)
			if info, err := os.Lstat(partialFile(t, dest)); err != nil || info.Size() != next || info.Mode() != 0600 {
				t.Fatalf("incorrect checkpoint: %+v, %v", info, err)
			}
		} else if err != nil || got.SHA256 != approval.SHA256 {
			t.Fatalf("completed: %+v, %v", got, err)
		}
	}
	out, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(out, data) {
		t.Fatalf("wrong artifact: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Dir(dest)); err != nil || len(entries) != 1 {
		t.Fatalf("leftover partial: %v, %v", entries, err)
	}
}

func TestApprovalAndIntegrity(t *testing.T) {
	data := []byte("approved")
	ok := approve(data)
	for _, tc := range []struct {
		name string
		a    Approval
	}{
		{"empty", Approval{}},
		{"invalid digest", Approval{SHA256: strings.Repeat("x", 64), Size: ok.Size}},
		{"negative size", Approval{SHA256: ok.SHA256, Size: -1}},
		{"different data", approve([]byte("replaced"))},
		{"longer file", approve(data[:3])},
		{"truncated file", approve(append(data, 'x'))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "out")
			if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, tc.a, Options{}); err == nil {
				t.Fatal("invalid transfer succeeded")
			}
			absent(t, dest)
		})
	}
	dest := filepath.Join(t.TempDir(), "out")
	if _, err := Transfer(t.Context(), bytes.NewReader(nil), dest, approve(nil), Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestCorruptPartialIsNeverPublished(t *testing.T) {
	data := []byte("the complete artifact")
	dest := filepath.Join(t.TempDir(), "out")
	a := approve(data)
	if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{MaxBytes: 5}); !errors.Is(err, ErrInterrupted) {
		t.Fatal(err)
	}
	if err := os.WriteFile(partialFile(t, dest), []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("corrupt prefix: %v", err)
	}
	absent(t, dest)
	result, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{})
	if err != nil || result.ResumedBytes != 0 {
		t.Fatalf("retry: %+v, %v", result, err)
	}
}

func TestCancellationAndReadFailure(t *testing.T) {
	data := make([]byte, bufferSize*3)
	a := approve(data)
	dest := filepath.Join(t.TempDir(), "out")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input := readerAt(func(p []byte, off int64) (int, error) {
		cancel()
		return copy(p, data[off:]), nil
	})
	if _, err := Transfer(ctx, input, dest, a, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	absent(t, dest)
	disconnected := errors.New("disconnected")
	input = func(p []byte, off int64) (int, error) { return 0, disconnected }
	if _, err := Transfer(t.Context(), input, dest, a, Options{}); !errors.Is(err, disconnected) {
		t.Fatalf("read failure: %v", err)
	}
	absent(t, dest)
	input = func(p []byte, off int64) (int, error) { return len(p) - 1, io.EOF }
	if _, err := Transfer(t.Context(), input, dest, a, Options{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("early EOF: %v", err)
	}
	absent(t, dest)
	if result, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); err != nil || result.ResumedBytes != bufferSize {
		t.Fatalf("resume: %+v, %v", result, err)
	}
}

func TestDestinationAndPartialLinks(t *testing.T) {
	data := []byte("incoming")
	dir := t.TempDir()
	target := filepath.Join(dir, "untouched")
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	deferredCheck := func() {
		t.Helper()
		b, err := os.ReadFile(target)
		if err != nil || string(b) != "old" {
			t.Fatalf("target changed: %q, %v", b, err)
		}
	}
	if err := os.Symlink(dir, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{target, dir + "/alias/out", dir + "/link", dir + "/../out", dir + "/.portus-conflict"} {
		if _, err := Transfer(t.Context(), bytes.NewReader(data), path, approve(data), Options{}); err == nil {
			t.Fatalf("unsafe path accepted: %s", path)
		}
		deferredCheck()
	}
	dest := filepath.Join(dir, "out")
	if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, approve(data), Options{MaxBytes: 1}); !errors.Is(err, ErrInterrupted) {
		t.Fatal(err)
	}
	part := partialFile(t, dest)
	for _, link := range []func(string, string) error{os.Link, os.Symlink} {
		if err := os.Remove(part); err != nil {
			t.Fatal(err)
		}
		if err := link(target, part); err != nil {
			t.Fatal(err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, approve(data), Options{}); err == nil {
			t.Fatal("partial link accepted")
		}
		deferredCheck()
		absent(t, dest)
	}
}

func TestBusyAndNoOverwriteOnPublication(t *testing.T) {
	data := []byte("incoming")
	dest := filepath.Join(t.TempDir(), "out")
	a := approve(data)
	input := readerAt(func(b []byte, off int64) (int, error) {
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, ErrBusy) {
			t.Fatalf("want busy, got %v", err)
		}
		if err := os.WriteFile(dest, []byte("created while transferring"), 0600); err != nil {
			t.Fatal(err)
		}
		return copy(b, data[off:]), nil
	})
	if _, err := Transfer(t.Context(), input, dest, a, Options{}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("want refusal to overwrite, got %v", err)
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != "created while transferring" {
		t.Fatalf("racing destination overwritten: %q, %v", got, err)
	}
}

func partNameFor(dest string, a Approval) string {
	key := sha256.Sum256(fmt.Appendf(nil, "%s/%d/%s", a.SHA256, a.Size, filepath.Base(dest)))
	return filepath.Join(filepath.Dir(dest), fmt.Sprintf(".portus-%x.part", key))
}

// TestPartialFilenameMatchesV1Format pins the exported v2 staging name to the
// exact v1.1 on-disk .portus-<hash>.part format shared with portus/comlinkxfer.
func TestPartialFilenameMatchesV1Format(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("abc"), bytes.Repeat([]byte{7}, 1<<20)} {
		a := approve(data)
		dest := filepath.Join(t.TempDir(), "artifact.bin")
		if got, want := filepath.Join(filepath.Dir(dest), PartialFilename(filepath.Base(dest), a)), partNameFor(dest, a); got != want {
			t.Fatalf("PartialFilename = %q, want v1.1 format %q", got, want)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{MaxBytes: 1}); len(data) > 1 && !errors.Is(err, ErrInterrupted) {
			t.Fatalf("interrupted transfer: %v", err)
		}
		if len(data) > 1 {
			if got := partialFile(t, dest); got != partNameFor(dest, a) {
				t.Fatalf("on-disk partial %q != %q", got, partNameFor(dest, a))
			}
		}
	}
}

func nlinkOf(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", path, err)
	}
	_, nlink, ok := statMeta(info)
	if !ok {
		t.Fatalf("missing stat meta for %s", path)
	}
	return nlink
}

func TestPostLinkCrashRecoveryNlink2(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"multi_block", bytes.Repeat([]byte("post-link crash recovery!\n"), 20_000)},
		{"zero_byte", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "artifact.bin")
			a := approve(tc.data)
			part := partNameFor(dest, a)

			// Simulate interruption strictly after root.Link(part, name) and before root.Remove(part).
			if err := os.WriteFile(part, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(part, dest); err != nil {
				t.Fatal(err)
			}
			if got := nlinkOf(t, dest); got != 2 {
				t.Fatalf("precondition nlink = %d, want 2", got)
			}

			neverRead := readerAt(func([]byte, int64) (int, error) {
				t.Fatal("source must not be read when recovering published destination")
				return 0, nil
			})
			res, err := Transfer(t.Context(), neverRead, dest, a, Options{})
			if err != nil {
				t.Fatalf("recovery Transfer failed: %v", err)
			}
			if !res.AlreadyPublished || res.SHA256 != a.SHA256 || res.ResumedBytes != 0 || res.WrittenBytes != 0 {
				t.Fatalf("unexpected recovery result: %+v", res)
			}
			absent(t, part)
			if got := nlinkOf(t, dest); got != 1 {
				t.Fatalf("post-recovery nlink = %d, want 1", got)
			}
			gotBytes, err := os.ReadFile(dest)
			if err != nil || !bytes.Equal(gotBytes, tc.data) {
				t.Fatalf("recovered bytes mismatch: err=%v len=%d", err, len(gotBytes))
			}
		})
	}
}

func TestAlreadyPublishedNlink1AndStalePartialFlock(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "published.bin")
	data := []byte("idempotent published artifact")
	a := approve(data)
	part := partNameFor(dest, a)

	first, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{})
	if err != nil || first.AlreadyPublished || first.SHA256 != a.SHA256 {
		t.Fatalf("initial publish: %+v, %v", first, err)
	}

	neverRead := readerAt(func([]byte, int64) (int, error) {
		t.Fatal("source read on already-published destination")
		return 0, nil
	})
	again, err := Transfer(t.Context(), neverRead, dest, a, Options{})
	if err != nil || !again.AlreadyPublished || again.SHA256 != a.SHA256 {
		t.Fatalf("idempotent retry: %+v, %v", again, err)
	}

	// Distinct-inode unlocked stale .part is cleaned up on retry.
	if err := os.WriteFile(part, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	cleaned, err := Transfer(t.Context(), neverRead, dest, a, Options{})
	if err != nil || !cleaned.AlreadyPublished || cleaned.SHA256 != a.SHA256 {
		t.Fatalf("stale cleanup retry: %+v, %v", cleaned, err)
	}
	absent(t, part)

	// Distinct-inode .part held under active flock is NOT removed and does not block.
	if err := os.WriteFile(part, []byte("active-writer"), 0600); err != nil {
		t.Fatal(err)
	}
	lockedFile, err := os.OpenFile(part, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockedFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lockedFile.Close()
		t.Fatal(err)
	}
	resLocked, err := Transfer(t.Context(), neverRead, dest, a, Options{})
	if err != nil || !resLocked.AlreadyPublished || resLocked.SHA256 != a.SHA256 {
		lockedFile.Close()
		t.Fatalf("locked partial retry: %+v, %v", resLocked, err)
	}
	if _, err := os.Lstat(part); err != nil {
		lockedFile.Close()
		t.Fatalf("actively flocked partial was unexpectedly removed: %v", err)
	}
	lockedFile.Close()

	// Once lock is released, subsequent retry cleans the stale partial.
	if _, err := Transfer(t.Context(), neverRead, dest, a, Options{}); err != nil {
		t.Fatalf("post-unlock retry: %v", err)
	}
	absent(t, part)

	// Unsafe partial (symlink or hardlink to victim) is never unlinked.
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, part); err != nil {
		t.Fatal(err)
	}
	if res, err := Transfer(t.Context(), neverRead, dest, a, Options{}); err != nil || !res.AlreadyPublished {
		t.Fatalf("symlink stale partial retry: %+v, %v", res, err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "preserve" {
		t.Fatalf("victim altered: %q, %v", got, err)
	}
	if _, err := os.Lstat(part); err != nil {
		t.Fatalf("symlink partial should not be removed by stale cleanup: %v", err)
	}
	_ = os.Remove(part)

	if err := os.Link(victim, part); err != nil {
		t.Fatal(err)
	}
	if res, err := Transfer(t.Context(), neverRead, dest, a, Options{}); err != nil || !res.AlreadyPublished {
		t.Fatalf("hardlink stale partial retry: %+v, %v", res, err)
	}
	if nlinkOf(t, victim) != 2 {
		t.Fatalf("hardlinked victim partial was unexpectedly unlinked")
	}
}

func TestRecoverPublishedFailClosed(t *testing.T) {
	data := []byte("approved payload content")
	a := approve(data)

	t.Run("digest_mismatch_same_size", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out")
		tampered := append([]byte(nil), data...)
		tampered[0] ^= 0xff
		if err := os.WriteFile(dest, tampered, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("want os.ErrExist, got %v", err)
		}
		got, _ := os.ReadFile(dest)
		if !bytes.Equal(got, tampered) {
			t.Fatal("tampered dest was overwritten")
		}
	})

	t.Run("symlink_to_matching_content", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real")
		dest := filepath.Join(dir, "sym")
		if err := os.WriteFile(realFile, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, dest); err != nil {
			t.Fatal(err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("symlink dest accepted: %v", err)
		}
	})

	t.Run("fifo_nonblock", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "pipe")
		if err := syscall.Mkfifo(dest, 0600); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("fifo dest accepted: %v", err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "subdir")
		if err := os.Mkdir(dest, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("directory dest accepted: %v", err)
		}
	})

	t.Run("nlink2_unrelated_link", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out")
		other := filepath.Join(dir, "external-hardlink")
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(dest, other); err != nil {
			t.Fatal(err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("nlink==2 with unrelated link accepted: %v", err)
		}
		if nlinkOf(t, dest) != 2 {
			t.Fatalf("unrelated link modified")
		}
	})

	t.Run("nlink3_extra_hardlink", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out")
		part := partNameFor(dest, a)
		extra := filepath.Join(dir, "extra-link")
		if err := os.WriteFile(part, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(part, dest); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(part, extra); err != nil {
			t.Fatal(err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("nlink==3 accepted: %v", err)
		}
		if nlinkOf(t, dest) != 3 {
			t.Fatalf("nlink==3 modified unexpectedly")
		}
	})

	t.Run("uid_mismatch", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out")
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		orig := geteuid
		geteuid = func() int { return orig() + 1 }
		t.Cleanup(func() { geteuid = orig })
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, os.ErrExist) {
			t.Fatalf("uid mismatch accepted: %v", err)
		}
	})

	t.Run("dangling_symlink_partial", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out")
		part := partNameFor(dest, a)
		if err := os.Symlink(filepath.Join(dir, "nonexistent-target"), part); err != nil {
			t.Fatal(err)
		}
		if _, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{}); err == nil {
			t.Fatal("dangling symlink partial accepted")
		}
		absent(t, dest)
	})

	t.Run("canceled_during_existing_check", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out")
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := Transfer(ctx, bytes.NewReader(data), dest, a, Options{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
	})
}

func TestPublicationRaceIdenticalContentCleansPartial(t *testing.T) {
	data := []byte("racing identical approved artifact")
	dest := filepath.Join(t.TempDir(), "out")
	a := approve(data)
	part := partNameFor(dest, a)

	input := readerAt(func(b []byte, off int64) (int, error) {
		// Another publisher completes publication with the exact approved bytes
		// while we are still reading into our locked partial.
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		return copy(b, data[off:]), nil
	})
	res, err := Transfer(t.Context(), input, dest, a, Options{})
	if err != nil {
		t.Fatalf("identical racing publication failed: %v", err)
	}
	if !res.AlreadyPublished || res.SHA256 != a.SHA256 {
		t.Fatalf("unexpected result: %+v", res)
	}
	absent(t, part)
	if nlinkOf(t, dest) != 1 {
		t.Fatalf("dest nlink = %d, want 1", nlinkOf(t, dest))
	}
}

func TestConcurrentTransferAndCrashRecoveryRace(t *testing.T) {
	data := bytes.Repeat([]byte("concurrent-race-payload-0123456789\n"), 12_000)
	a := approve(data)

	t.Run("concurrent_publish_and_retry", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out.bin")
		const workers = 16
		var published atomic.Int32
		var already atomic.Int32
		var busy atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{})
				if errors.Is(err, ErrBusy) {
					busy.Add(1)
					return
				}
				if err != nil {
					t.Errorf("unexpected error: %v", err)
					return
				}
				if res.SHA256 != a.SHA256 {
					t.Errorf("digest mismatch: %+v", res)
					return
				}
				if res.AlreadyPublished {
					already.Add(1)
				} else {
					published.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if published.Load() != 1 {
			t.Fatalf("publishers = %d (already=%d busy=%d), want exactly 1", published.Load(), already.Load(), busy.Load())
		}
		if nlinkOf(t, dest) != 1 {
			t.Fatalf("final nlink = %d, want 1", nlinkOf(t, dest))
		}
		absent(t, partNameFor(dest, a))
	})

	t.Run("concurrent_nlink2_crash_recovery", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "crash.bin")
		part := partNameFor(dest, a)
		if err := os.WriteFile(part, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(part, dest); err != nil {
			t.Fatal(err)
		}

		const workers = 16
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := Transfer(t.Context(), bytes.NewReader(data), dest, a, Options{})
				if err != nil {
					t.Errorf("concurrent crash recovery error: %v", err)
					return
				}
				if !res.AlreadyPublished || res.SHA256 != a.SHA256 {
					t.Errorf("unexpected crash recovery result: %+v", res)
				}
			}()
		}
		close(start)
		wg.Wait()
		if nlinkOf(t, dest) != 1 {
			t.Fatalf("final nlink = %d, want 1", nlinkOf(t, dest))
		}
		absent(t, part)
	})
}
