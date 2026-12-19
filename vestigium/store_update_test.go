package vestigium_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/vestigium"
)

func TestUpdateCreateModifyAndPermissions(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	t1 := mustTime(t, "2026-12-13T10:05:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")

	graphPath := filepath.Join(t.TempDir(), "nested", "graph.json")

	if err := vestigium.Update("", func(*vestigium.Graph) error { return nil }); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("empty path err = %v, want ErrInvalidInput", err)
	}
	if err := vestigium.Update(graphPath, nil); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("nil callback err = %v, want ErrInvalidInput", err)
	}

	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		_, err := g.Add(vestigium.ClaimInput{
			ID:             "root",
			Statement:      "initial claim",
			EvidenceSHA256: vestigium.DigestString("v1"),
			Author:         "worker",
			Confidence:     0.9,
			Expiry:         exp,
		}, t0)
		return err
	}); err != nil {
		t.Fatalf("initial Update: %v", err)
	}

	info, err := os.Lstat(graphPath)
	if err != nil {
		t.Fatalf("lstat created graph: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("created graph perm = %04o, want 0600", perm)
	}
	assertOnlyFileInDir(t, filepath.Dir(graphPath), "graph.json")

	if err := os.Chmod(graphPath, 0o640); err != nil {
		t.Fatalf("chmod 0640: %v", err)
	}

	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		_, err := g.Add(vestigium.ClaimInput{
			ID:             "child",
			Statement:      "dependent claim",
			EvidenceSHA256: vestigium.DigestString("child-v1"),
			Author:         "worker",
			Dependencies:   []string{"root"},
			Confidence:     0.85,
			Expiry:         exp,
		}, t1)
		return err
	}); err != nil {
		t.Fatalf("second Update: %v", err)
	}

	info, err = os.Lstat(graphPath)
	if err != nil {
		t.Fatalf("lstat updated graph: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o640 {
		t.Fatalf("updated graph perm = %04o, want 0640", perm)
	}
	assertOnlyFileInDir(t, filepath.Dir(graphPath), "graph.json")

	loaded, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("load graph: %v", err)
	}
	if loaded.Len() != 2 {
		t.Fatalf("loaded len = %d, want 2", loaded.Len())
	}
}

func TestUpdateCallbackErrorAndPanicLeaveNoChangesOrLeakedLock(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	t1 := mustTime(t, "2026-12-13T10:05:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")
	sentinel := errors.New("abort update")

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing.json")

	// 1. Callback error on non-existent file creates no graph file and leaks no lock.
	err := vestigium.Update(missingPath, func(g *vestigium.Graph) error {
		_, addErr := g.Add(vestigium.ClaimInput{
			ID:             "ephemeral",
			EvidenceSHA256: vestigium.DigestString("e"),
			Author:         "u",
			Confidence:     0.9,
			Expiry:         exp,
		}, t0)
		if addErr != nil {
			return addErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Update missing err = %v, want %v", err, sentinel)
	}
	if _, statErr := os.Lstat(missingPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("missingPath should not exist after failed callback, statErr = %v", statErr)
	}
	assertDirEmpty(t, dir)

	// 2. Subsequent Update succeeds immediately (lock was not leaked).
	if err := vestigium.Update(missingPath, func(g *vestigium.Graph) error {
		_, err := g.Add(vestigium.ClaimInput{
			ID:             "seed",
			EvidenceSHA256: vestigium.DigestString("seed-v1"),
			Author:         "u",
			Confidence:     0.9,
			Expiry:         exp,
		}, t0)
		return err
	}); err != nil {
		t.Fatalf("follow-up Update after error: %v", err)
	}

	beforeBytes, err := os.ReadFile(missingPath)
	if err != nil {
		t.Fatalf("read seed file: %v", err)
	}

	// 3. Callback error on existing file leaves disk bytes unchanged and leaks no lock.
	err = vestigium.Update(missingPath, func(g *vestigium.Graph) error {
		if _, addErr := g.Add(vestigium.ClaimInput{
			ID:             "should-not-persist",
			EvidenceSHA256: vestigium.DigestString("bad"),
			Author:         "u",
			Confidence:     0.5,
			Expiry:         exp,
		}, t1); addErr != nil {
			return addErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Update existing err = %v, want %v", err, sentinel)
	}
	afterBytes, err := os.ReadFile(missingPath)
	if err != nil {
		t.Fatalf("read after failed Update: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("file changed on callback error:\nbefore=%s\nafter=%s", beforeBytes, afterBytes)
	}
	assertOnlyFileInDir(t, dir, "missing.json")

	// 4. Panic inside callback releases lock and leaves file unchanged.
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatalf("expected panic to propagate")
			}
		}()
		_ = vestigium.Update(missingPath, func(g *vestigium.Graph) error {
			_, _ = g.Add(vestigium.ClaimInput{
				ID:             "panicked",
				EvidenceSHA256: vestigium.DigestString("p"),
				Author:         "u",
				Confidence:     0.5,
				Expiry:         exp,
			}, t1)
			panic("boom")
		})
	}()
	afterPanicBytes, err := os.ReadFile(missingPath)
	if err != nil {
		t.Fatalf("read after panic: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterPanicBytes) {
		t.Fatalf("file changed on callback panic")
	}
	assertOnlyFileInDir(t, dir, "missing.json")

	// 5. Follow-up Update after error and panic succeeds cleanly.
	if err := vestigium.Update(missingPath, func(g *vestigium.Graph) error {
		_, err := g.Add(vestigium.ClaimInput{
			ID:             "after-recovery",
			EvidenceSHA256: vestigium.DigestString("ok"),
			Author:         "u",
			Confidence:     0.95,
			Expiry:         exp,
		}, t1)
		return err
	}); err != nil {
		t.Fatalf("Update after panic recovery: %v", err)
	}
	g, err := vestigium.Load(missingPath)
	if err != nil {
		t.Fatalf("load after recovery: %v", err)
	}
	if g.Len() != 2 {
		t.Fatalf("graph len = %d, want 2", g.Len())
	}
}

func TestUpdateRefusesSymlinksAndNonRegularPaths(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(targetPath, []byte("preserve me"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}

	// Symlink destination.
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	called := false
	err := vestigium.Update(linkPath, func(*vestigium.Graph) error {
		called = true
		return nil
	})
	if !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Update symlink err = %v, want ErrInvalidInput", err)
	}
	if called {
		t.Fatalf("callback should not run for symlink destination")
	}
	if got, rerr := os.ReadFile(targetPath); rerr != nil || string(got) != "preserve me" {
		t.Fatalf("symlink target modified: %q err=%v", string(got), rerr)
	}

	// Dangling symlink destination.
	danglingPath := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(filepath.Join(dir, "nope.txt"), danglingPath); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	if err := vestigium.Update(danglingPath, func(*vestigium.Graph) error {
		called = true
		return nil
	}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Update dangling symlink err = %v, want ErrInvalidInput", err)
	}
	if called {
		t.Fatalf("callback should not run for dangling symlink")
	}

	// Directory destination.
	if err := vestigium.Update(dir, func(*vestigium.Graph) error {
		called = true
		return nil
	}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Update directory err = %v, want ErrInvalidInput", err)
	}
	if called {
		t.Fatalf("callback should not run for directory destination")
	}

	// Symlink pre-placed at lock file path.
	graphPath := filepath.Join(dir, "graph.json")
	lockPath := filepath.Join(dir, ".graph.json.lock")
	if err := os.Symlink(targetPath, lockPath); err != nil {
		t.Fatalf("lock symlink: %v", err)
	}
	if err := vestigium.Update(graphPath, func(*vestigium.Graph) error {
		called = true
		return nil
	}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Update with symlink lock file err = %v, want ErrInvalidInput", err)
	}
	if called {
		t.Fatalf("callback should not run when lock file is a symlink")
	}
	if err := vestigium.Save(graphPath, vestigium.New()); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("Save with symlink lock file err = %v, want ErrInvalidInput", err)
	}
	if got, rerr := os.ReadFile(targetPath); rerr != nil || string(got) != "preserve me" {
		t.Fatalf("lock symlink target modified: %q err=%v", string(got), rerr)
	}
}

func TestSaveSerializesWithUpdate(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")
	graphPath := filepath.Join(t.TempDir(), "serialized.json")

	entered := make(chan struct{})
	release := make(chan struct{})
	updateDone := make(chan error, 1)

	go func() {
		updateDone <- vestigium.Update(graphPath, func(g *vestigium.Graph) error {
			close(entered)
			<-release
			_, err := g.Add(vestigium.ClaimInput{
				ID:             "from-update",
				EvidenceSHA256: vestigium.DigestString("u"),
				Author:         "update",
				Confidence:     0.9,
				Expiry:         exp,
			}, t0)
			return err
		})
	}()

	<-entered

	saveGraph := vestigium.New()
	_, _ = saveGraph.Add(vestigium.ClaimInput{
		ID:             "from-save",
		EvidenceSHA256: vestigium.DigestString("s"),
		Author:         "save",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0)

	saveDone := make(chan error, 1)
	go func() {
		saveDone <- vestigium.Save(graphPath, saveGraph)
	}()

	select {
	case err := <-saveDone:
		t.Fatalf("Save completed while Update still held lock (err=%v)", err)
	case <-time.After(75 * time.Millisecond):
	}

	close(release)

	if err := <-updateDone; err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if err := <-saveDone; err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("Load after serialized Save: %v", err)
	}
	if _, ok := loaded.Get("from-save"); !ok || loaded.Len() != 1 {
		t.Fatalf("expected Save to commit after Update released lock, got len=%d", loaded.Len())
	}
	assertOnlyFileInDir(t, filepath.Dir(graphPath), "serialized.json")
}

func TestUpdateConcurrentInProcess(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "concurrent.json")

	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		_, err := g.Add(vestigium.ClaimInput{
			ID:             "shared",
			EvidenceSHA256: vestigium.DigestString("rev-1"),
			Author:         "init",
			Confidence:     0.9,
			Expiry:         exp,
		}, t0)
		return err
	}); err != nil {
		t.Fatalf("seed graph: %v", err)
	}

	const writers = 20
	const errorWriters = 6
	var wg sync.WaitGroup
	errCh := make(chan error, writers+errorWriters+4)

	// Concurrent readers verify atomic rename never exposes partial JSON.
	var stopReaders atomic.Bool
	var readerWG sync.WaitGroup
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for !stopReaders.Load() {
				g, err := vestigium.Load(graphPath)
				if err != nil {
					errCh <- fmt.Errorf("concurrent Load failed: %w", err)
					return
				}
				if _, ok := g.Get("shared"); !ok {
					errCh <- errors.New("concurrent Load missed shared claim")
					return
				}
			}
		}()
	}

	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ts := t0.Add(time.Duration(idx+1) * time.Second)
			err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
				if _, err := g.Add(vestigium.ClaimInput{
					ID:             fmt.Sprintf("claim-%02d", idx),
					EvidenceSHA256: vestigium.DigestString(fmt.Sprintf("ev-%d", idx)),
					Author:         "goroutine",
					Dependencies:   []string{"shared"},
					Confidence:     0.9,
					Expiry:         exp,
				}, ts); err != nil {
					return err
				}
				digest := vestigium.DigestString(fmt.Sprintf("shared-%d", idx))
				_, err := g.Revise(vestigium.ClaimRevision{
					ID:             "shared",
					EvidenceSHA256: &digest,
				}, ts)
				return err
			})
			if err != nil {
				errCh <- fmt.Errorf("writer %d: %w", idx, err)
			}
		}(i)
	}

	for i := 0; i < errorWriters; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			wantErr := fmt.Errorf("intentional error %d", idx)
			err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
				_, _ = g.Add(vestigium.ClaimInput{
					ID:             fmt.Sprintf("failed-%02d", idx),
					EvidenceSHA256: vestigium.DigestString("nope"),
					Author:         "goroutine",
					Confidence:     0.5,
					Expiry:         exp,
				}, t0.Add(time.Minute))
				return wantErr
			})
			if !errors.Is(err, wantErr) {
				errCh <- fmt.Errorf("errorWriter %d got %v, want %v", idx, err, wantErr)
			}
		}(i)
	}

	wg.Wait()
	stopReaders.Store(true)
	readerWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}

	g, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("final Load: %v", err)
	}
	if g.Len() != 1+writers {
		t.Fatalf("final len = %d, want %d", g.Len(), 1+writers)
	}
	shared, ok := g.Get("shared")
	if !ok {
		t.Fatalf("shared claim missing")
	}
	if shared.Revision != 1+writers {
		t.Fatalf("shared revision = %d, want %d", shared.Revision, 1+writers)
	}
	for i := 0; i < writers; i++ {
		id := fmt.Sprintf("claim-%02d", i)
		if _, ok := g.Get(id); !ok {
			t.Fatalf("missing claim %q", id)
		}
	}
	for i := 0; i < errorWriters; i++ {
		id := fmt.Sprintf("failed-%02d", i)
		if _, ok := g.Get(id); ok {
			t.Fatalf("aborted claim %q should not exist", id)
		}
	}
	assertOnlyFileInDir(t, dir, "concurrent.json")
}

func TestUpdateConcurrentCrossProcess(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "crossproc.json")

	if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
		_, err := g.Add(vestigium.ClaimInput{
			ID:             "shared",
			EvidenceSHA256: vestigium.DigestString("init"),
			Author:         "parent",
			Confidence:     0.9,
			Expiry:         exp,
		}, t0)
		return err
	}); err != nil {
		t.Fatalf("seed graph: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	const procs = 6
	const iters = 5
	var wg sync.WaitGroup
	errCh := make(chan error, procs)

	for p := 0; p < procs; p++ {
		wg.Add(1)
		go func(procID int) {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=^TestUpdateCrossProcessHelper$")
			cmd.Env = append(os.Environ(),
				"VESTIGIUM_HELPER_MODE=concurrent",
				"VESTIGIUM_HELPER_GRAPH="+graphPath,
				fmt.Sprintf("VESTIGIUM_HELPER_PROC=%d", procID),
				fmt.Sprintf("VESTIGIUM_HELPER_ITERS=%d", iters),
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				errCh <- fmt.Errorf("proc %d failed: %v\n%s", procID, err, string(out))
			}
		}(p)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	g, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("final Load: %v", err)
	}
	wantClaims := 1 + procs*iters
	if g.Len() != wantClaims {
		t.Fatalf("final len = %d, want %d", g.Len(), wantClaims)
	}
	shared, ok := g.Get("shared")
	if !ok {
		t.Fatalf("missing shared claim")
	}
	if shared.Revision != uint64(wantClaims) {
		t.Fatalf("shared revision = %d, want %d", shared.Revision, wantClaims)
	}
	assertOnlyFileInDir(t, dir, "crossproc.json")
}

func TestUpdateCrossProcessCrashAutoReleasesLock(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("OS-level auto-release flock test targets Linux/macOS")
	}

	dir := t.TempDir()
	graphPath := filepath.Join(dir, "crash.json")
	readyPath := filepath.Join(dir, "ready.flag")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cmd := exec.Command(exe, "-test.run=^TestUpdateCrossProcessHelper$")
	cmd.Env = append(os.Environ(),
		"VESTIGIUM_HELPER_MODE=hold-and-wait",
		"VESTIGIUM_HELPER_GRAPH="+graphPath,
		"VESTIGIUM_HELPER_READY="+readyPath,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("timed out waiting for helper to acquire lock")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Hard-kill the process while it holds the lock inside Update.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper: %v", err)
	}
	_ = cmd.Wait()
	_ = os.Remove(readyPath)

	// Parent must acquire the lock immediately without hanging and commit cleanly.
	done := make(chan error, 1)
	go func() {
		done <- vestigium.Update(graphPath, func(g *vestigium.Graph) error {
			if _, ok := g.Get("uncommitted-from-killed"); ok {
				return errors.New("killed helper's mutation should not have been saved")
			}
			_, err := g.Add(vestigium.ClaimInput{
				ID:             "recovered",
				EvidenceSHA256: vestigium.DigestString("recovered"),
				Author:         "parent",
				Confidence:     0.95,
				Expiry:         mustTime(t, "2026-12-14T10:00:00Z"),
			}, mustTime(t, "2026-12-13T10:00:00Z"))
			return err
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("parent Update after killed holder failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("parent Update hung after killed holder; OS lock was not auto-released")
	}

	g, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("Load after crash recovery: %v", err)
	}
	if _, ok := g.Get("recovered"); !ok || g.Len() != 1 {
		t.Fatalf("unexpected graph after crash recovery: len=%d", g.Len())
	}
	assertOnlyFileInDir(t, dir, "crash.json")
}

func TestUpdateCrossProcessHelper(t *testing.T) {
	mode := os.Getenv("VESTIGIUM_HELPER_MODE")
	if mode == "" {
		return
	}
	graphPath := os.Getenv("VESTIGIUM_HELPER_GRAPH")
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")

	switch mode {
	case "concurrent":
		var procID, iters int
		_, _ = fmt.Sscanf(os.Getenv("VESTIGIUM_HELPER_PROC"), "%d", &procID)
		_, _ = fmt.Sscanf(os.Getenv("VESTIGIUM_HELPER_ITERS"), "%d", &iters)
		for i := 0; i < iters; i++ {
			ts := t0.Add(time.Duration(procID*100+i+1) * time.Second)
			if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
				if _, err := g.Add(vestigium.ClaimInput{
					ID:             fmt.Sprintf("p%d-c%d", procID, i),
					EvidenceSHA256: vestigium.DigestString(fmt.Sprintf("p%d-c%d", procID, i)),
					Author:         fmt.Sprintf("proc-%d", procID),
					Dependencies:   []string{"shared"},
					Confidence:     0.9,
					Expiry:         exp,
				}, ts); err != nil {
					return err
				}
				digest := vestigium.DigestString(fmt.Sprintf("shared-p%d-c%d", procID, i))
				_, err := g.Revise(vestigium.ClaimRevision{
					ID:             "shared",
					EvidenceSHA256: &digest,
				}, ts)
				return err
			}); err != nil {
				t.Fatalf("helper update p%d i%d: %v", procID, i, err)
			}
		}
	case "hold-and-wait":
		readyPath := os.Getenv("VESTIGIUM_HELPER_READY")
		_ = vestigium.Update(graphPath, func(g *vestigium.Graph) error {
			_, _ = g.Add(vestigium.ClaimInput{
				ID:             "uncommitted-from-killed",
				EvidenceSHA256: vestigium.DigestString("killed"),
				Author:         "helper",
				Confidence:     0.5,
				Expiry:         exp,
			}, t0)
			if err := os.WriteFile(readyPath, []byte("locked"), 0o600); err != nil {
				return err
			}
			time.Sleep(30 * time.Second)
			return nil
		})
	}
}

func assertOnlyFileInDir(t *testing.T, dir, wantName string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %q: %v", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != wantName {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("directory %q entries = %v, want only [%s]", dir, names, wantName)
	}
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %q: %v", dir, err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("directory %q entries = %v, want empty", dir, names)
	}
}
