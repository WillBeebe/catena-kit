package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/catena-kit/speculum/testis"
)

func TestExchangeFiles(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(file(name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	identity := func(role string) speculum.PublicKeyFile {
		t.Helper()
		k, p, err := speculum.GenerateKeyPair(role, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := speculum.WriteKeyPair(file(role+".key"), file(role+".pub"), k, p, false); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pair := testis.Pair{Schema: "tessera/pair/v1", Owner: identity("owner").Public, Witness: identity("witness").Public}
	raw, err := json.Marshal(pair)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	write("pair", raw)
	write("source", []byte("first source"))
	write("recipe", []byte("recipe"))
	common := []string{"--pair", file("pair"), "--pair-sha256", fmt.Sprintf("%x", sha256.Sum256(raw)),
		"--source", file("source"), "--recipe", file("recipe"), "--request", file("request")}
	call := func(pass bool, op string, extra ...string) any {
		t.Helper()
		args := append([]string{op}, common...)
		v, err := run(append(args, extra...), now)
		if (err == nil) != pass {
			t.Fatalf("operation %s, want success %v, got %v", op, pass, err)
		}
		return v
	}
	call(true, "request", "--key", file("owner.key"))
	call(false, "request", "--key", file("owner.key"))
	call(true, "inspect")
	compare := []string{"--owner-file", file("owner"), "--witness-file", file("witness"),
		"--owner-reply", file("owner.reply"), "--witness-reply", file("witness.reply")}
	for _, r := range []string{"owner", "witness"} {
		write(r, []byte("same"))
		args := []string{"--role", r, "--reply", file(r + ".reply")}
		call(true, "respond", append(args, "--artifact", file(r), "--key", file(r+".key"))...)
		call(true, "verify", args...)
		want := "unavailable"
		if r == "witness" {
			want = "reproduced"
		}
		if result := call(true, "compare", compare...).(testis.Result); result.Verdict != want {
			t.Fatal(result)
		}
	}
	write("witness.reply", []byte("bad reply"))
	call(false, "compare", compare...)
	write("source", []byte("changed"))
	call(false, "inspect")
	write("source", []byte("first source"))
	write("pair", append([]byte(" "), raw...))
	call(false, "inspect")
	common[3] = fmt.Sprintf("%x", sha256.Sum256(append([]byte(" "), raw...)))
	call(false, "inspect")
}
