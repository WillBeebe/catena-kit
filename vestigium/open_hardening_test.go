package vestigium_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/WillBeebe/catena-kit/vestigium"
)

func TestLoadHardeningRejectsSymlinksNonRegularAndOversized(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")

	dir := t.TempDir()
	outsideDir := t.TempDir()

	g := vestigium.New()
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "root",
		Statement:      "valid persisted claim",
		EvidenceSHA256: vestigium.DigestString("root-evidence"),
		Author:         "agent",
		Confidence:     0.95,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add root: %v", err)
	}

	validPath := filepath.Join(dir, "valid.json")
	if err := vestigium.Save(validPath, g); err != nil {
		t.Fatalf("save valid: %v", err)
	}
	outsideValid := filepath.Join(outsideDir, "outside.json")
	if err := vestigium.Save(outsideValid, g); err != nil {
		t.Fatalf("save outside: %v", err)
	}

	// Empty, blank, directory, and trailing-slash paths fail closed.
	for _, bad := range []string{"", "   ", dir, validPath + "/"} {
		if _, err := vestigium.Load(bad); !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Errorf("Load(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}

	// Non-positive limit rejected.
	for _, limit := range []int64{0, -1} {
		if _, err := vestigium.LoadWithLimit(validPath, limit); !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Errorf("LoadWithLimit(limit=%d) err = %v, want ErrInvalidInput", limit, err)
		}
	}

	// Exact byte-size boundary succeeds; 1 byte smaller fails closed with ErrFileTooLarge.
	raw, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatalf("read valid: %v", err)
	}
	exactSize := int64(len(raw))
	loaded, err := vestigium.LoadWithLimit(validPath, exactSize)
	if err != nil || loaded.Len() != 1 {
		t.Fatalf("LoadWithLimit(exact=%d) failed: len=%d err=%v", exactSize, loaded.Len(), err)
	}
	if _, err := vestigium.LoadWithLimit(validPath, exactSize-1); !errors.Is(err, vestigium.ErrFileTooLarge) {
		t.Fatalf("LoadWithLimit(exact-1=%d) err = %v, want ErrFileTooLarge", exactSize-1, err)
	}

	// Sparse file exceeding DefaultMaxGraphBytes fails closed in Load without OOM.
	oversizedPath := filepath.Join(dir, "oversized-graph.json")
	of, err := os.OpenFile(oversizedPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create oversized graph: %v", err)
	}
	if err := of.Truncate(vestigium.DefaultMaxGraphBytes + 1); err != nil {
		_ = of.Close()
		t.Fatalf("truncate oversized graph: %v", err)
	}
	_ = of.Close()
	if _, err := vestigium.Load(oversizedPath); !errors.Is(err, vestigium.ErrFileTooLarge) {
		t.Fatalf("Load(oversized) err = %v, want ErrFileTooLarge", err)
	}
	// OpenOrCreate must also fail closed on oversized files (never pretend ErrNotExist).
	if _, err := vestigium.OpenOrCreate(oversizedPath); !errors.Is(err, vestigium.ErrFileTooLarge) {
		t.Fatalf("OpenOrCreate(oversized) err = %v, want ErrFileTooLarge", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Same-dir symlink, cross-dir symlink, dangling symlink, and symlink-to-dir fail closed.
	sameDirLink := filepath.Join(dir, "same-dir-link.json")
	if err := os.Symlink(validPath, sameDirLink); err != nil {
		t.Fatalf("symlink same-dir: %v", err)
	}
	crossDirLink := filepath.Join(dir, "cross-dir-link.json")
	if err := os.Symlink(outsideValid, crossDirLink); err != nil {
		t.Fatalf("symlink cross-dir: %v", err)
	}
	danglingLink := filepath.Join(dir, "dangling-link.json")
	if err := os.Symlink(filepath.Join(dir, "missing-target.json"), danglingLink); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	for _, link := range []string{sameDirLink, crossDirLink, danglingLink, dirLink} {
		if _, err := vestigium.Load(link); !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Errorf("Load(%q) err = %v, want ErrInvalidInput", link, err)
		}
		if _, err := vestigium.OpenOrCreate(link); !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Errorf("OpenOrCreate(%q) err = %v, want ErrInvalidInput", link, err)
		}
	}
}

func TestDigestFileHardeningRejectsSymlinksNonRegularAndOversized(t *testing.T) {
	dir := t.TempDir()
	outsideDir := t.TempDir()

	payload := bytes.Repeat([]byte("evidence-chunk-"), 16) // 240 bytes
	evPath := filepath.Join(dir, "evidence.bin")
	if err := os.WriteFile(evPath, payload, 0o600); err != nil {
		t.Fatalf("write evidence: %v", err)
	}
	outsideEv := filepath.Join(outsideDir, "outside.bin")
	if err := os.WriteFile(outsideEv, payload, 0o600); err != nil {
		t.Fatalf("write outside evidence: %v", err)
	}

	wantDigest := vestigium.DigestBytes(payload)

	// Exact limit passes; 1 byte smaller fails closed with ErrFileTooLarge.
	got, err := vestigium.DigestFileWithLimit(evPath, int64(len(payload)))
	if err != nil {
		t.Fatalf("DigestFileWithLimit(exact) err = %v", err)
	}
	if got != wantDigest {
		t.Fatalf("DigestFileWithLimit = %q, want %q", got, wantDigest)
	}
	if _, err := vestigium.DigestFileWithLimit(evPath, int64(len(payload))-1); !errors.Is(err, vestigium.ErrFileTooLarge) {
		t.Fatalf("DigestFileWithLimit(exact-1) err = %v, want ErrFileTooLarge", err)
	}

	// Non-positive limit rejected.
	if _, err := vestigium.DigestFileWithLimit(evPath, 0); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("DigestFileWithLimit(0) err = %v, want ErrInvalidInput", err)
	}

	// Empty, directory, and trailing slash fail closed.
	for _, bad := range []string{"", "   ", dir, evPath + "/"} {
		if _, err := vestigium.DigestFile(bad); !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Errorf("DigestFile(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}

	// Sparse file exceeding DefaultMaxEvidenceBytes fails closed in DigestFile.
	oversizedEv := filepath.Join(dir, "huge-evidence.bin")
	ef, err := os.OpenFile(oversizedEv, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create oversized evidence: %v", err)
	}
	if err := ef.Truncate(vestigium.DefaultMaxEvidenceBytes + 1); err != nil {
		_ = ef.Close()
		t.Fatalf("truncate oversized evidence: %v", err)
	}
	_ = ef.Close()
	if _, err := vestigium.DigestFile(oversizedEv); !errors.Is(err, vestigium.ErrFileTooLarge) {
		t.Fatalf("DigestFile(oversized) err = %v, want ErrFileTooLarge", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Symlinks (same-dir, cross-dir, dangling) fail closed.
	sameLink := filepath.Join(dir, "same-ev-link.bin")
	if err := os.Symlink(evPath, sameLink); err != nil {
		t.Fatalf("symlink same: %v", err)
	}
	crossLink := filepath.Join(dir, "cross-ev-link.bin")
	if err := os.Symlink(outsideEv, crossLink); err != nil {
		t.Fatalf("symlink cross: %v", err)
	}
	danglingLink := filepath.Join(dir, "dangling-ev-link.bin")
	if err := os.Symlink(filepath.Join(dir, "nope.bin"), danglingLink); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}
	for _, link := range []string{sameLink, crossLink, danglingLink} {
		if _, err := vestigium.DigestFile(link); !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Errorf("DigestFile(%q) err = %v, want ErrInvalidInput", link, err)
		}
	}
}
