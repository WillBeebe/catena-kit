package vestigium_test

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/catena-kit/vestigium"
)

// TestMaxInt64LimitDoesNotOverflow guards against maxBytes+1 wrapping to
// math.MinInt64, which previously made io.LimitReader read zero bytes.
func TestMaxInt64LimitDoesNotOverflow(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")
	dir := t.TempDir()

	g := vestigium.New()
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "root",
		EvidenceSHA256: vestigium.DigestString("root"),
		Author:         "agent",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add: %v", err)
	}
	graphPath := filepath.Join(dir, "graph.json")
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded, err := vestigium.LoadWithLimit(graphPath, math.MaxInt64)
	if err != nil {
		t.Fatalf("LoadWithLimit(MaxInt64) err = %v", err)
	}
	if loaded.Len() != 1 {
		t.Fatalf("LoadWithLimit(MaxInt64) len = %d, want 1", loaded.Len())
	}

	payload := []byte("non-empty evidence payload")
	evPath := filepath.Join(dir, "evidence.bin")
	if err := os.WriteFile(evPath, payload, 0o600); err != nil {
		t.Fatalf("write evidence: %v", err)
	}
	got, err := vestigium.DigestFileWithLimit(evPath, math.MaxInt64)
	if err != nil {
		t.Fatalf("DigestFileWithLimit(MaxInt64) err = %v", err)
	}
	if want := vestigium.DigestBytes(payload); got != want {
		t.Fatalf("DigestFileWithLimit(MaxInt64) = %s, want %s (empty-read digest would be %s)",
			got, want, vestigium.DigestBytes(nil))
	}
}
