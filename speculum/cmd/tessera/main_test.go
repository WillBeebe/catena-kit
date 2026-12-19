package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/catena-kit/speculum/tessera"
)

func call(t *testing.T, args ...string) map[string]string {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Schema, Project, Status, Summary string
		Result                           map[string]string
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != "agent-report/v1" || report.Project != "tessera" || report.Status != "ok" || report.Summary == "" {
		t.Fatal("unexpected report")
	}
	return report.Result
}

func refuse(t *testing.T, args ...string) {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err == nil || out.Len() != 0 {
		t.Fatalf("expected refusal without stdout, got %v, %q", err, out.String())
	}
}

func TestLocalPairingAndRotation(t *testing.T) {
	dir := t.TempDir()
	gen := func(label string) (string, string) {
		target := filepath.Join(dir, label)
		args := []string{"keygen", "--dir", target, "--label", label}
		r := call(t, args...)
		if len(r) != 1 || r["public_id"] == "" {
			t.Fatal("keygen should only emit the public identity")
		}
		refuse(t, args...)
		privPath, pubPath := filepath.Join(target, "private.json"), filepath.Join(target, "public.json")
		info, err := os.Stat(privPath)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("private key mode, %v", err)
		}
		priv, err := speculum.LoadPrivateKey(privPath)
		if err != nil || priv.PublicID != r["public_id"] {
			t.Fatalf("private file mismatch, %v", err)
		}
		pub, err := speculum.LoadPublicKey(pubPath)
		if err != nil || pub.PublicID != r["public_id"] {
			t.Fatalf("public file mismatch, %v", err)
		}
		return pubPath, r["public_id"]
	}
	a, aid := gen("alice")
	b, bid := gen("bob")
	c, cid := gen("carol")
	out := filepath.Join(dir, "pair.json")
	args := []string{"pair", "--owner", a, "--owner-id", aid, "--witness", b, "--witness-id", bid, "--out", out}
	refuse(t, "pair", "--owner", a, "--owner-id", aid, "--witness", c, "--witness-id", bid, "--out", out)
	r := call(t, args...)
	if r["owner_id"] != aid || r["witness_id"] != bid {
		t.Fatal("unexpected identities")
	}
	refuse(t, args...)
	wire, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tessera.Verify(wire, r["pair_sha256"]); err != nil {
		t.Fatal(err)
	}
	call(t, "verify", "--pair", out, "--pair-sha256", r["pair_sha256"])
	next := filepath.Join(dir, "next.json")
	n := call(t, "rotate", "--pair", out, "--pair-sha256", r["pair_sha256"], "--role", "witness", "--replacement", c, "--replacement-id", cid, "--out", next)
	if n["previous_pair_sha256"] != r["pair_sha256"] || n["witness_id"] != cid || n["owner_id"] != aid {
		t.Fatal("rotation ancestry mismatch")
	}
	call(t, "verify", "--pair", next, "--pair-sha256", n["pair_sha256"])
	refuse(t, "verify", "--pair", out, "--pair-sha256", n["pair_sha256"])
	original, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(original, wire) {
		t.Fatal("rotation changed original file")
	}
}

func TestCommands(t *testing.T) {
	call(t, "demo")
	refuse(t, "demo", "other")
	refuse(t, "verify", "--pair", "untrusted")
	refuse(t, "keygen", "--dir", filepath.Join(t.TempDir(), "a"), "--label", "one", "--label=two")
}
