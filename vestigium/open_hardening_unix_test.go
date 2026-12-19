//go:build unix

package vestigium_test

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/vestigium"
)

func TestLoadAndDigestFileRejectFIFO(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "pipe.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	// Load must fail closed immediately on an idle FIFO without blocking.
	loadDone := make(chan error, 1)
	go func() {
		_, err := vestigium.Load(fifoPath)
		loadDone <- err
	}()
	select {
	case err := <-loadDone:
		if !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Fatalf("Load(fifo) err = %v, want ErrInvalidInput", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Load hung on idle FIFO")
	}

	// DigestFile must fail closed immediately on an idle FIFO without blocking.
	digestDone := make(chan error, 1)
	go func() {
		_, err := vestigium.DigestFile(fifoPath)
		digestDone <- err
	}()
	select {
	case err := <-digestDone:
		if !errors.Is(err, vestigium.ErrInvalidInput) {
			t.Fatalf("DigestFile(fifo) err = %v, want ErrInvalidInput", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("DigestFile hung on idle FIFO")
	}
}
