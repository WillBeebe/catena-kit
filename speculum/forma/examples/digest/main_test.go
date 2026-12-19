package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "message")
	var out bytes.Buffer
	if err := run(path, &out); err == nil {
		t.Fatal("accepted missing input")
	}
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(path, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n" {
		t.Fatalf("digest: %q", got)
	}
}
