package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/WillBeebe/catena-kit/vestigium"
)

func TestCLIRejectsSymlinkEvidenceAndOversizedGraph(t *testing.T) {
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "graph.json")

	// Oversized graph file fails closed on stale and list.
	oversized := filepath.Join(dir, "oversized.json")
	f, err := os.OpenFile(oversized, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create oversized: %v", err)
	}
	if err := f.Truncate(vestigium.DefaultMaxGraphBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate oversized: %v", err)
	}
	_ = f.Close()

	var out, errBuf bytes.Buffer
	if code := run([]string{"stale", "-file", oversized, "-at", "2026-12-13T12:00:00Z"}, &out, &errBuf); code != 1 {
		t.Fatalf("stale on oversized graph exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "maximum allowed size") {
		t.Fatalf("expected size limit error, got %q", errBuf.String())
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Symlink passed to -evidence-file must fail closed on add.
	evTarget := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(evTarget, []byte("sensitive"), 0o600); err != nil {
		t.Fatalf("write evidence target: %v", err)
	}
	evLink := filepath.Join(dir, "ev-link.txt")
	if err := os.Symlink(evTarget, evLink); err != nil {
		t.Fatalf("symlink evidence: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"add",
		"-file", graphPath,
		"-id", "bad-ev",
		"-evidence-file", evLink,
		"-author", "op",
		"-confidence", "0.9",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("add with symlink -evidence-file exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "symlink") {
		t.Fatalf("expected symlink error for -evidence-file, got %q", errBuf.String())
	}

	// Symlink passed to stale -file must fail closed without reading target.
	validGraph := filepath.Join(dir, "valid.json")
	out.Reset()
	errBuf.Reset()
	if c := run([]string{
		"add",
		"-file", validGraph,
		"-id", "root",
		"-sha256", vestigium.DigestString("ok"),
		"-author", "op",
		"-confidence", "0.9",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf); c != 0 {
		t.Fatalf("seed valid graph failed (%d): %s", c, errBuf.String())
	}
	graphLink := filepath.Join(dir, "graph-link.json")
	if err := os.Symlink(validGraph, graphLink); err != nil {
		t.Fatalf("symlink graph: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"stale", "-file", graphLink, "-at", "2026-12-13T12:00:00Z"}, &out, &errBuf); code != 1 {
		t.Fatalf("stale on symlink graph exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "symlink") {
		t.Fatalf("expected symlink error for stale -file, got %q", errBuf.String())
	}
}
