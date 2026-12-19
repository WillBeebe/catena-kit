package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/catena-kit/speculum/forma"
)

func TestPlanAndRefusals(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "name with spaces.go")
	plan := filepath.Join(dir, "recipe.json")
	prog := filepath.Join(dir, "binary")
	if err := os.WriteFile(src, forma.DigestSource(), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"plan", "--source", src, "--out", plan}
	r, err := run(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if r.SourceSHA256 != forma.SHA256(forma.DigestSource()) || r.RecipeSHA256 != forma.SHA256(data) || r.GoVersion == "" {
		t.Fatalf("mismatched report: %+v", r)
	}
	if _, err := run(t.Context(), args); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing file: %v", err)
	}
	if err := publish(plan, []byte("other"), 0600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("late collision: %v", err)
	}
	if unchanged, err := os.ReadFile(plan); err != nil || !bytes.Equal(data, unchanged) {
		t.Fatal("replaced existing file")
	}
	if err := os.WriteFile(plan, bytes.TrimSpace(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t.Context(), []string{"build", "--source", src, "--recipe", plan, "--out", prog}); err == nil {
		t.Fatal("accepted edited recipe")
	}
	if _, err := os.Stat(prog); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected output: %v", err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"run"}, {"demo", "ignored"}, {"plan"}, {"build", "--source", "a", "--out", "b"}} {
		if _, err := run(t.Context(), args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
