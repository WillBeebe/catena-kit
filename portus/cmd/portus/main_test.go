package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(t *testing.T, code int, args ...string) report {
	t.Helper()
	var data, diag bytes.Buffer
	if got := run(t.Context(), args, &data, &diag); got != code {
		t.Fatalf("want exit %d, got %d: %s %s", code, got, data.Bytes(), diag.Bytes())
	}
	var rep report
	if err := json.Unmarshal(data.Bytes(), &rep); err != nil || rep.Schema != "agent-report/v1" || rep.Project != "portus" {
		t.Fatalf("bad report: %s, %v", data.Bytes(), err)
	}
	return rep
}

func TestDemo(t *testing.T) {
	r := invoke(t, 0, "demo")
	if r.Status != "ok" || r.Result.ResumedBytes != 1<<20 || r.Result.WrittenBytes != 3<<20 || len(r.Result.SHA256) != 64 {
		t.Fatalf("wrong demo result: %+v", r)
	}
}

func TestReceive(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "output")
	if err := os.WriteFile(src, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"receive", "--source", src, "--dest", dst, "--sha256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "--size", "3"}
	first := invoke(t, 2, append(args, "--max-bytes", "1")...)
	if first.Status != "attention" || first.Result.WrittenBytes != 1 || first.Result.SHA256 != "" {
		t.Fatalf("invalid partial report: %+v", first)
	}
	final := invoke(t, 0, args...)
	if final.Status != "ok" || final.Result.ResumedBytes != 1 || final.Result.WrittenBytes != 2 || final.Result.SHA256 != args[6] || final.Result.AlreadyPublished {
		t.Fatalf("invalid completion report: %+v", final)
	}
	idempotent := invoke(t, 0, args...)
	if idempotent.Status != "ok" || !idempotent.Result.AlreadyPublished || idempotent.Result.SHA256 != args[6] || strings.Contains(idempotent.Summary, dir) {
		t.Fatalf("invalid idempotent report: %+v", idempotent)
	}
	otherSrc := filepath.Join(dir, "other")
	if err := os.WriteFile(otherSrc, []byte("xyz"), 0600); err != nil {
		t.Fatal(err)
	}
	conflictArgs := []string{"receive", "--source", otherSrc, "--dest", dst, "--sha256", "3608bca1e44ea6c4d268eb6db02260269892c0b42b86bbf1e77a6fa16c3c9282", "--size", "3"}
	conflict := invoke(t, 1, conflictArgs...)
	if conflict.Status != "error" || strings.Contains(conflict.Summary, dir) {
		t.Fatalf("invalid conflict report: %+v", conflict)
	}
}
