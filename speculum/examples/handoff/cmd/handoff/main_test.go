package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/catena-kit/speculum/examples/handoff"
)

func TestCLIDemoEmitsValidAgentReportV1(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exited %d, stderr=%q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}

	var report handoff.AgentReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal demo stdout: %v\nraw=%s", err, stdout.String())
	}
	if report.Schema != handoff.AgentReportSchema {
		t.Errorf("schema=%q, want %q", report.Schema, handoff.AgentReportSchema)
	}
	if report.Project != handoff.ProjectName {
		t.Errorf("project=%q, want %q", report.Project, handoff.ProjectName)
	}
	if report.Status != handoff.StatusOK {
		t.Errorf("status=%q, want %q", report.Status, handoff.StatusOK)
	}
	if !report.Result.Verified || !report.Result.ArtifactDigestMatch {
		t.Errorf("expected verified=true and artifact_digest_match=true, got %+v", report.Result)
	}
	if report.Result.Outcome != "accepted" {
		t.Errorf("outcome=%q, want accepted", report.Result.Outcome)
	}
	if report.Result.ProvenanceScope != handoff.ProvenanceScopeOffline {
		t.Errorf("provenance_scope=%q, want %q", report.Result.ProvenanceScope, handoff.ProvenanceScopeOffline)
	}
}

func TestCLISampleThenVerifySuccessAndNegativeCases(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "sample")

	var sampleOut, sampleErr bytes.Buffer
	if code := run([]string{"sample", "--out-dir", outDir}, &sampleOut, &sampleErr); code != exitOK {
		t.Fatalf("sample exited %d, stderr=%q", code, sampleErr.String())
	}

	var exported handoff.SampleExport
	if err := json.Unmarshal(sampleOut.Bytes(), &exported); err != nil {
		t.Fatalf("unmarshal sample output: %v", err)
	}
	if exported.ExpectedTaskID == "" || exported.ExpectedResultHash == "" {
		t.Fatalf("sample export missing separate pins: %+v", exported)
	}

	// Verify success case via CLI.
	var verifyOut, verifyErr bytes.Buffer
	code := run([]string{
		"verify",
		"--handoff", exported.HandoffPath,
		"--artifact", exported.ArtifactPath,
		"--slot", exported.Slot,
		"--expected-task-id", exported.ExpectedTaskID,
		"--expected-result-hash", exported.ExpectedResultHash,
	}, &verifyOut, &verifyErr)
	if code != exitOK {
		t.Fatalf("verify exited %d, stdout=%s stderr=%s", code, verifyOut.String(), verifyErr.String())
	}
	var okReport handoff.AgentReport
	if err := json.Unmarshal(verifyOut.Bytes(), &okReport); err != nil {
		t.Fatalf("unmarshal verify output: %v", err)
	}
	if okReport.Status != handoff.StatusOK || !okReport.Result.Verified {
		t.Fatalf("expected verified ok report, got %+v", okReport)
	}
	if okReport.Result.TaskID != exported.ExpectedTaskID {
		t.Errorf("task_id=%q, want %q", okReport.Result.TaskID, exported.ExpectedTaskID)
	}
	if okReport.Result.ResultHash != exported.ExpectedResultHash {
		t.Errorf("result_hash=%q, want %q", okReport.Result.ResultHash, exported.ExpectedResultHash)
	}

	// Negative case 1: wrong result hash pin.
	wrongPin := flipFirstHexChar(exported.ExpectedResultHash)
	var badPinOut, badPinErr bytes.Buffer
	code = run([]string{
		"verify",
		"--handoff", exported.HandoffPath,
		"--artifact", exported.ArtifactPath,
		"--slot", exported.Slot,
		"--expected-task-id", exported.ExpectedTaskID,
		"--expected-result-hash", wrongPin,
	}, &badPinOut, &badPinErr)
	if code != exitFail {
		t.Fatalf("wrong pin verify exited %d, want %d", code, exitFail)
	}
	var badPinReport handoff.AgentReport
	if err := json.Unmarshal(badPinOut.Bytes(), &badPinReport); err != nil {
		t.Fatalf("unmarshal bad pin report: %v", err)
	}
	if badPinReport.Status != handoff.StatusError || badPinReport.Result.Verified {
		t.Fatalf("expected error report for wrong pin, got %+v", badPinReport)
	}
	if badPinReport.Result.ReasonCode != handoff.ReasonHandoffVerifyFailed {
		t.Errorf("reason_code=%q, want %q", badPinReport.Result.ReasonCode, handoff.ReasonHandoffVerifyFailed)
	}

	// Negative case 2: mutated local artifact.
	mutatedPath := filepath.Join(outDir, "mutated.json")
	origBytes, err := os.ReadFile(exported.ArtifactPath)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	mutatedBytes := append(append([]byte(nil), origBytes...), '!')
	if err := os.WriteFile(mutatedPath, mutatedBytes, 0o600); err != nil {
		t.Fatalf("write mutated artifact: %v", err)
	}

	var mutOut, mutErr bytes.Buffer
	code = run([]string{
		"verify",
		"--handoff", exported.HandoffPath,
		"--artifact", mutatedPath,
		"--slot", exported.Slot,
		"--expected-task-id", exported.ExpectedTaskID,
		"--expected-result-hash", exported.ExpectedResultHash,
	}, &mutOut, &mutErr)
	if code != exitFail {
		t.Fatalf("mutated artifact verify exited %d, want %d", code, exitFail)
	}
	var mutReport handoff.AgentReport
	if err := json.Unmarshal(mutOut.Bytes(), &mutReport); err != nil {
		t.Fatalf("unmarshal mutated artifact report: %v", err)
	}
	if mutReport.Status != handoff.StatusError || mutReport.Result.Verified || mutReport.Result.ArtifactDigestMatch {
		t.Fatalf("expected unverified mismatch report, got %+v", mutReport)
	}
	if mutReport.Result.ReasonCode != handoff.ReasonArtifactDigestMismatch {
		t.Errorf("reason_code=%q, want %q", mutReport.Result.ReasonCode, handoff.ReasonArtifactDigestMismatch)
	}

	// Negative case 3: --out aliasing --handoff or --artifact is rejected.
	var aliasOut, aliasErr bytes.Buffer
	code = run([]string{
		"verify",
		"--handoff", exported.HandoffPath,
		"--artifact", exported.ArtifactPath,
		"--slot", exported.Slot,
		"--expected-task-id", exported.ExpectedTaskID,
		"--expected-result-hash", exported.ExpectedResultHash,
		"--out", exported.HandoffPath,
	}, &aliasOut, &aliasErr)
	if code != exitUsage {
		t.Fatalf("aliased --out exited %d, want %d (stderr=%q)", code, exitUsage, aliasErr.String())
	}

	// Verify --out writes 0600 permissions without overriding restrictive umask.
	reportOutPath := filepath.Join(outDir, "receipt.json")
	var fileOut, fileErr bytes.Buffer
	code = run([]string{
		"verify",
		"--handoff", exported.HandoffPath,
		"--artifact", exported.ArtifactPath,
		"--slot", exported.Slot,
		"--expected-task-id", exported.ExpectedTaskID,
		"--expected-result-hash", exported.ExpectedResultHash,
		"--out", reportOutPath,
	}, &fileOut, &fileErr)
	if code != exitOK {
		t.Fatalf("verify --out exited %d, stderr=%q", code, fileErr.String())
	}
	info, err := os.Lstat(reportOutPath)
	if err != nil {
		t.Fatalf("lstat receipt: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("receipt file mode=%04o, want 0600", perm)
	}
}

func TestCLIUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no args", args: nil, want: "Usage:"},
		{name: "unknown subcommand", args: []string{"bogus"}, want: "unknown subcommand"},
		{name: "verify missing flags", args: []string{"verify"}, want: "missing required flag"},
		{name: "verify positional args", args: []string{"verify", "--handoff", "a", "--artifact", "b", "--slot", "s", "--expected-task-id", strings.Repeat("a", 64), "--expected-result-hash", strings.Repeat("b", 64), "extra"}, want: "unexpected positional"},
		{name: "sample missing out-dir", args: []string{"sample"}, want: "missing required flag"},
		{name: "demo extra positional", args: []string{"demo", "extra"}, want: "unexpected positional"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != exitUsage {
				t.Fatalf("got exit code %d, want %d (stderr=%q)", code, exitUsage, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr=%q does not contain %q", stderr.String(), tc.want)
			}
			if stdout.Len() != 0 {
				t.Errorf("expected empty stdout on usage error, got %q", stdout.String())
			}
		})
	}
}

func flipFirstHexChar(hexDigest string) string {
	if hexDigest == "" {
		return "0"
	}
	if hexDigest[0] == '0' {
		return "1" + hexDigest[1:]
	}
	return "0" + hexDigest[1:]
}
