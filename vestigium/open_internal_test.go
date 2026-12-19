package vestigium

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyOpenedRegularDetectsSameFileMismatch(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.json")
	pathB := filepath.Join(dir, "b.json")
	if err := os.WriteFile(pathA, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write a: %v", err)
	}
	if err := os.WriteFile(pathB, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write b: %v", err)
	}

	infoA, err := os.Lstat(pathA)
	if err != nil {
		t.Fatalf("lstat a: %v", err)
	}
	infoB, err := os.Lstat(pathB)
	if err != nil {
		t.Fatalf("lstat b: %v", err)
	}

	// Identical file info passes verification.
	if err := verifyOpenedRegular(pathA, infoA, infoA, 1024); err != nil {
		t.Fatalf("same FileInfo unexpectedly rejected: %v", err)
	}

	// Distinct FileInfo (simulating a TOCTOU swap between Lstat and OpenFile) must fail closed.
	err = verifyOpenedRegular(pathA, infoA, infoB, 1024)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("TOCTOU SameFile mismatch err = %v, want ErrInvalidInput", err)
	}

	// Size exceeding cap on finfo must fail closed with ErrFileTooLarge.
	err = verifyOpenedRegular(pathA, infoA, infoA, 1)
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("oversized finfo err = %v, want ErrFileTooLarge", err)
	}
}
