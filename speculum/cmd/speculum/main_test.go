package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/catena-kit/speculum"
)

func decodeSingleAgentReport(t *testing.T, data []byte) speculum.AgentReport {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	var rep speculum.AgentReport
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("decode agent report: %v\nraw: %s", err, string(data))
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("expected exactly one JSON object on stdout, found trailing data: %v", extra)
	}
	if rep.Schema != speculum.AgentReportSchema {
		t.Fatalf("schema = %q, want %q", rep.Schema, speculum.AgentReportSchema)
	}
	if rep.Project != speculum.ProjectName {
		t.Fatalf("project = %q, want %q", rep.Project, speculum.ProjectName)
	}
	switch rep.Status {
	case speculum.StatusOK, speculum.StatusAttention, speculum.StatusError:
	default:
		t.Fatalf("unexpected status %q", rep.Status)
	}
	if strings.TrimSpace(rep.Summary) == "" {
		t.Fatalf("summary must be non-empty")
	}
	return rep
}

func TestCLIDemoContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exit = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("demo stderr not empty: %s", stderr.String())
	}
	rep := decodeSingleAgentReport(t, stdout.Bytes())
	if rep.Status != speculum.StatusOK {
		t.Fatalf("demo status = %q, want ok", rep.Status)
	}
}

func TestCLIWorkflowEndToEnd(t *testing.T) {
	dir := t.TempDir()

	privA := filepath.Join(dir, "a.priv.json")
	pubA := filepath.Join(dir, "a.pub.json")
	privB := filepath.Join(dir, "b.priv.json")
	pubB := filepath.Join(dir, "b.pub.json")

	// 1. Keygen for two distinct builders.
	for _, tc := range []struct {
		priv, pub, label string
	}{
		{privA, pubA, "builder-a"},
		{privB, pubB, "builder-b"},
	} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"keygen", "--out-private", tc.priv, "--out-public", tc.pub, "--label", tc.label}, &out, &errBuf); code != exitOK {
			t.Fatalf("keygen %s exit=%d stdout=%s", tc.label, code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("keygen status=%q", rep.Status)
		}
	}

	// 2. Prepare recipe and artifacts.
	recipePath := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(recipePath, []byte("CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags=-buildid=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	artA := filepath.Join(dir, "bin-a")
	artB := filepath.Join(dir, "bin-b")
	artDiv := filepath.Join(dir, "bin-div")
	if err := os.WriteFile(artA, []byte("identical-binary-bytes-12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artB, []byte("identical-binary-bytes-12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artDiv, []byte("identical-binary-bytes-99999"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Digest helper.
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"digest", "--file", recipePath}, &out, &errBuf); code != exitOK {
			t.Fatalf("digest exit=%d stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("digest status=%q", rep.Status)
		}
	}

	// 4. Attest all three builds.
	attA := filepath.Join(dir, "att-a.json")
	attB := filepath.Join(dir, "att-b.json")
	attDiv := filepath.Join(dir, "att-div.json")
	const rev = "git:11223344556677889900"

	for _, tc := range []struct {
		key, art, out string
	}{
		{privA, artA, attA},
		{privB, artB, attB},
		{privB, artDiv, attDiv},
	} {
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest",
			"--key", tc.key,
			"--artifact", tc.art,
			"--artifact-name", "service-bin",
			"--source-revision", rev,
			"--recipe-file", recipePath,
			"--out", tc.out,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("attest exit=%d stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("attest status=%q", rep.Status)
		}
	}

	// 5. Verify single attestation (positive + wrong key negative).
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"verify", "--attestation", attA, "--key", pubA, "--artifact", artA, "--expect-source", rev, "--expect-recipe-file", recipePath}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("verify positive exit=%d stdout=%s", code, out.String())
		}
		if rep := decodeSingleAgentReport(t, out.Bytes()); rep.Status != speculum.StatusOK {
			t.Fatalf("verify status=%q", rep.Status)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"verify", "--attestation", attA, "--key", pubB}, &out, &errBuf)
		if code != exitError {
			t.Fatalf("verify wrong key exit=%d, want 1", code)
		}
		if rep := decodeSingleAgentReport(t, out.Bytes()); rep.Status != speculum.StatusError {
			t.Fatalf("verify wrong key status=%q, want error", rep.Status)
		}
	}

	// 6. Compare reproduced -> exit 0, status ok, writes --out report.
	{
		reportOut := filepath.Join(dir, "repro-report.json")
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--attestation-a", attA, "--key-a", pubA,
			"--attestation-b", attB, "--key-b", pubB,
			"--artifact-a", artA, "--artifact-b", artB,
			"--require-files",
			"--expect-source", rev,
			"--expect-recipe-file", recipePath,
			"--out", reportOut,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("compare reproduced exit=%d stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("compare reproduced status=%q, want ok", rep.Status)
		}
		saved, err := os.ReadFile(reportOut)
		if err != nil {
			t.Fatalf("read --out report: %v", err)
		}
		_ = decodeSingleAgentReport(t, saved)
	}

	// 7. Compare signed mismatch -> exit 2, status attention.
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--attestation-a", attA, "--key-a", pubA,
			"--attestation-b", attDiv, "--key-b", pubB,
			"--artifact-a", artA, "--artifact-b", artDiv,
			"--require-files",
		}, &out, &errBuf)
		if code != exitSignedMismatch {
			t.Fatalf("compare signed_mismatch exit=%d, want 2; stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusAttention {
			t.Fatalf("compare signed_mismatch status=%q, want attention", rep.Status)
		}
	}

	// 8. Compare same signer -> exit 1, status error.
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--attestation-a", attA, "--key-a", pubA,
			"--attestation-b", attA, "--key-b", pubA,
		}, &out, &errBuf)
		if code != exitError {
			t.Fatalf("compare same signer exit=%d, want 1; stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusError {
			t.Fatalf("compare same signer status=%q, want error", rep.Status)
		}
	}

	// 9. Compare --require-files --artifact <unrelated-file> when A != B -> exit 1 (unverifiable, NOT signed_mismatch).
	unrelated := filepath.Join(dir, "unrelated.bin")
	if err := os.WriteFile(unrelated, []byte("neither-a-nor-b"), 0o644); err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--attestation-a", attA, "--key-a", pubA,
			"--attestation-b", attDiv, "--key-b", pubB,
			"--require-files",
			"--artifact", unrelated,
		}, &out, &errBuf)
		if code != exitError {
			t.Fatalf("compare unrelated shared artifact exit=%d, want 1; stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusError {
			t.Fatalf("compare unrelated shared artifact status=%q, want error", rep.Status)
		}
	}

	// 10. Blank explicit flags on verify and compare must be rejected (exit 1, never silently skipped).
	for _, args := range [][]string{
		{"verify", "--attestation", attA, "--key", pubA, "--artifact", " "},
		{"verify", "--attestation", attA, "--key", pubA, "--artifact", ""},
		{"verify", "--attestation", attA, "--key", pubA, "--expect-recipe-digest", " "},
		{"verify", "--attestation", attA, "--key", pubA, "--expect-recipe-file", " "},
		{"verify", "--attestation", attA, "--key", pubA, "--expect-source", " "},
		{"compare", "--attestation-a", attA, "--key-a", pubA, "--attestation-b", attB, "--key-b", pubB, "--artifact", " "},
		{"compare", "--attestation-a", attA, "--key-a", pubA, "--attestation-b", attB, "--key-b", pubB, "--expect-recipe-digest", " "},
	} {
		var out, errBuf bytes.Buffer
		if code := run(args, &out, &errBuf); code != exitError {
			t.Fatalf("run(%v) exit=%d, want 1; stdout=%s", args, code, out.String())
		}
		if rep := decodeSingleAgentReport(t, out.Bytes()); rep.Status != speculum.StatusError {
			t.Fatalf("run(%v) status=%q, want error", args, rep.Status)
		}
	}

	// 11. Symlink artifact rejected across digest, attest, verify, and compare.
	artLink := filepath.Join(dir, "link-a.bin")
	if err := os.Symlink(artA, artLink); err == nil {
		for _, args := range [][]string{
			{"digest", "--file", artLink},
			{"attest", "--key", privA, "--artifact", artLink, "--source-revision", rev, "--recipe-file", recipePath, "--out", filepath.Join(dir, "link-att.json")},
			{"verify", "--attestation", attA, "--key", pubA, "--artifact", artLink},
			{"compare", "--attestation-a", attA, "--key-a", pubA, "--attestation-b", attB, "--key-b", pubB, "--artifact-a", artLink, "--artifact-b", artB},
		} {
			var out, errBuf bytes.Buffer
			if code := run(args, &out, &errBuf); code != exitError {
				t.Fatalf("symlink run(%v) exit=%d, want 1; stdout=%s", args, code, out.String())
			}
			if rep := decodeSingleAgentReport(t, out.Bytes()); rep.Status != speculum.StatusError {
				t.Fatalf("symlink run(%v) status=%q, want error", args, rep.Status)
			}
		}
	}
}

func TestCLIFailureExitsAndHelp(t *testing.T) {
	cases := [][]string{
		{},
		{"unknown-cmd"},
		{"demo", "--bogus"},
		{"keygen"},
		{"digest"},
		{"attest", "--out", "x.json"},
		{"compare", "--unknown-flag"},
	}
	for _, args := range cases {
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != exitError {
			t.Errorf("run(%v) exit=%d, want 1", args, code)
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusError {
			t.Errorf("run(%v) status=%q, want error", args, rep.Status)
		}
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"help"}, &out, &errBuf); code != exitOK {
		t.Fatalf("help exit=%d, want 0", code)
	}
	if !strings.Contains(out.String(), "speculum compare") {
		t.Fatalf("unexpected help text: %s", out.String())
	}
}
