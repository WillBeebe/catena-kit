package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/vestigium"
)

func TestCLIReviseMissingGraphPreservesSemantics(t *testing.T) {
	dir := t.TempDir()

	// Missing file in existing directory.
	missingPath := filepath.Join(dir, "missing.json")
	var out, errBuf bytes.Buffer
	code := run([]string{"revise", "-file", missingPath, "-id", "root", "-at", "2026-12-13T12:00:00Z"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("revise missing file exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "load graph") {
		t.Fatalf("expected load graph error, got %q", errBuf.String())
	}
	if _, err := os.Lstat(missingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing graph file should not be created, lstat err = %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("unexpected files left after missing-file revise: %v", entries)
	}

	// Missing file in nonexistent nested directory must not create parent directory.
	nestedDir := filepath.Join(dir, "does-not-exist")
	nestedMissing := filepath.Join(nestedDir, "missing.json")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"revise", "-file", nestedMissing, "-id", "root", "-at", "2026-12-13T12:00:00Z"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("revise nested missing file exit = %d, want 1", code)
	}
	if _, err := os.Lstat(nestedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing parent directory should not be created on revise, lstat err = %v", err)
	}
}

func TestCLIAddAndReviseRefuseSymlinkAndLeakNoLock(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(targetPath, []byte("keep intact"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{
		"add",
		"-file", linkPath,
		"-id", "root",
		"-sha256", vestigium.DigestString("v1"),
		"-author", "op",
		"-confidence", "0.9",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("add symlink exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "symlink") {
		t.Fatalf("expected symlink error on add, got %q", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"revise",
		"-file", linkPath,
		"-id", "root",
		"-at", "2026-12-13T12:05:00Z",
	}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("revise symlink exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "symlink") {
		t.Fatalf("expected symlink error on revise, got %q", errBuf.String())
	}

	if got, err := os.ReadFile(targetPath); err != nil || string(got) != "keep intact" {
		t.Fatalf("symlink target altered: %q err=%v", string(got), err)
	}

	// Failed add (missing dependency) must leave existing graph unchanged and leak no lock.
	graphPath := filepath.Join(dir, "graph.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"add",
		"-file", graphPath,
		"-id", "seed",
		"-sha256", vestigium.DigestString("seed"),
		"-author", "op",
		"-confidence", "0.9",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("add seed failed (%d): %s", code, errBuf.String())
	}
	beforeBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read seed: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"add",
		"-file", graphPath,
		"-id", "bad",
		"-deps", "nonexistent",
		"-sha256", vestigium.DigestString("bad"),
		"-author", "op",
		"-confidence", "0.9",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:01:00Z",
	}, &out, &errBuf); code != 1 {
		t.Fatalf("bad add exit = %d, want 1", code)
	}
	afterBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read after bad add: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("failed add mutated graph file")
	}

	// Verify follow-up revise succeeds immediately (no leaked lock).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"revise",
		"-file", graphPath,
		"-id", "seed",
		"-sha256", vestigium.DigestString("seed-v2"),
		"-at", "2026-12-13T12:02:00Z",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("follow-up revise failed (%d): %s", code, errBuf.String())
	}
	if _, err := os.Lstat(filepath.Join(dir, ".graph.json.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file leaked after CLI operations: lstat err = %v", err)
	}
}

func TestCLIConcurrentAddReviseAndLibraryUpdate(t *testing.T) {
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "shared.json")

	var out, errBuf bytes.Buffer
	if code := run([]string{
		"add",
		"-file", graphPath,
		"-id", "root",
		"-sha256", vestigium.DigestString("root-v1"),
		"-author", "init",
		"-confidence", "0.95",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("seed add failed (%d): %s", code, errBuf.String())
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	const cliAdds = 6
	const cliRevises = 5
	const libUpdates = 6
	var wg sync.WaitGroup
	errCh := make(chan error, cliAdds+cliRevises+libUpdates)

	// Separate OS processes running CLI add.
	for i := 0; i < cliAdds; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=^TestCLIConcurrentHelper$")
			cmd.Env = append(os.Environ(),
				"VESTIGIUM_CLI_HELPER=add",
				"VESTIGIUM_CLI_GRAPH="+graphPath,
				fmt.Sprintf("VESTIGIUM_CLI_IDX=%d", idx),
			)
			if output, err := cmd.CombinedOutput(); err != nil {
				errCh <- fmt.Errorf("cli add %d: %v\n%s", idx, err, string(output))
			}
		}(i)
	}

	// Separate OS processes running CLI revise on root.
	for i := 0; i < cliRevises; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=^TestCLIConcurrentHelper$")
			cmd.Env = append(os.Environ(),
				"VESTIGIUM_CLI_HELPER=revise",
				"VESTIGIUM_CLI_GRAPH="+graphPath,
				fmt.Sprintf("VESTIGIUM_CLI_IDX=%d", idx),
			)
			if output, err := cmd.CombinedOutput(); err != nil {
				errCh <- fmt.Errorf("cli revise %d: %v\n%s", idx, err, string(output))
			}
		}(i)
	}

	// Concurrent in-process vestigium.Update calls (simulating Nectere writeback).
	tBase := time.Date(2026, 12, 13, 12, 10, 0, 0, time.UTC)
	exp := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	for i := 0; i < libUpdates; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := vestigium.Update(graphPath, func(g *vestigium.Graph) error {
				_, err := g.Add(vestigium.ClaimInput{
					ID:             fmt.Sprintf("nectere-%02d", idx),
					EvidenceSHA256: vestigium.DigestString(fmt.Sprintf("nectere-%d", idx)),
					Author:         "nectere-writeback",
					Dependencies:   []string{"root"},
					Confidence:     0.9,
					Expiry:         exp,
				}, tBase.Add(time.Duration(idx)*time.Second))
				return err
			}); err != nil {
				errCh <- fmt.Errorf("lib update %d: %w", idx, err)
			}
		}(i)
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
	wantLen := 1 + cliAdds + libUpdates
	if g.Len() != wantLen {
		t.Fatalf("final len = %d, want %d", g.Len(), wantLen)
	}
	root, ok := g.Get("root")
	if !ok {
		t.Fatalf("root claim missing")
	}
	if root.Revision != 1+cliRevises {
		t.Fatalf("root revision = %d, want %d", root.Revision, 1+cliRevises)
	}
	for i := 0; i < cliAdds; i++ {
		if _, ok := g.Get(fmt.Sprintf("cli-%02d", i)); !ok {
			t.Fatalf("missing cli claim %d", i)
		}
	}
	for i := 0; i < libUpdates; i++ {
		if _, ok := g.Get(fmt.Sprintf("nectere-%02d", i)); !ok {
			t.Fatalf("missing nectere claim %d", i)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "shared.json" {
		t.Fatalf("unexpected files in dir after concurrent CLI+Update: %v", entries)
	}
}

func TestCLIConcurrentHelper(t *testing.T) {
	mode := os.Getenv("VESTIGIUM_CLI_HELPER")
	if mode == "" {
		return
	}
	graphPath := os.Getenv("VESTIGIUM_CLI_GRAPH")
	var idx int
	_, _ = fmt.Sscanf(os.Getenv("VESTIGIUM_CLI_IDX"), "%d", &idx)

	var out, errBuf bytes.Buffer
	switch mode {
	case "add":
		code := run([]string{
			"add",
			"-file", graphPath,
			"-id", fmt.Sprintf("cli-%02d", idx),
			"-deps", "root",
			"-sha256", vestigium.DigestString(fmt.Sprintf("cli-%d", idx)),
			"-author", "operator-cli",
			"-confidence", "0.9",
			"-expiry", "2026-12-14T00:00:00Z",
			"-at", fmt.Sprintf("2026-12-13T12:05:%02dZ", idx),
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("helper cli add %d failed (%d): %s", idx, code, errBuf.String())
		}
	case "revise":
		code := run([]string{
			"revise",
			"-file", graphPath,
			"-id", "root",
			"-sha256", vestigium.DigestString(fmt.Sprintf("root-rev-%d", idx)),
			"-at", fmt.Sprintf("2026-12-13T12:06:%02dZ", idx),
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("helper cli revise %d failed (%d): %s", idx, code, errBuf.String())
		}
	}
}
