package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/catena-kit/vestigium"
)

func TestCLIDemoContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("demo exited with %d, stderr=%q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("demo wrote unexpected stderr: %q", stderr.String())
	}

	// Verify stdout is exactly one JSON object with no trailing data.
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var report struct {
		Schema  string     `json:"schema"`
		Project string     `json:"project"`
		Status  string     `json:"status"`
		Summary string     `json:"summary"`
		Result  demoResult `json:"result"`
	}
	if err := dec.Decode(&report); err != nil {
		t.Fatalf("decode demo stdout: %v\nstdout=%s", err, stdout.String())
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		t.Fatalf("expected exactly one JSON object on stdout, found trailing token: %v", err)
	}

	if report.Schema != "agent-report/v1" {
		t.Fatalf("schema = %q, want agent-report/v1", report.Schema)
	}
	if report.Project != "vestigium" {
		t.Fatalf("project = %q, want vestigium", report.Project)
	}
	if report.Status != "ok" {
		t.Fatalf("status = %q, want ok", report.Status)
	}
	if strings.TrimSpace(report.Summary) == "" {
		t.Fatalf("summary must be non-empty")
	}
	if !report.Result.ReopenedVerified {
		t.Fatalf("expected reopened_verified=true")
	}
	if report.Result.StaleBeforeRevision != 0 {
		t.Fatalf("stale_before_revision = %d, want 0", report.Result.StaleBeforeRevision)
	}
	if len(report.Result.InvalidatedDependents) != 2 {
		t.Fatalf("invalidated_dependents = %v, want 2 dependents", report.Result.InvalidatedDependents)
	}
	if len(report.Result.RevalidationQueue) != 2 {
		t.Fatalf("revalidation_queue len = %d, want 2", len(report.Result.RevalidationQueue))
	}
	if report.Result.RevalidationQueue[0].ClaimID != "svc-auth-policy" || report.Result.RevalidationQueue[1].ClaimID != "deploy-readiness" {
		t.Fatalf("unexpected queue order: %+v", report.Result.RevalidationQueue)
	}
}

func TestCLIUserFileWorkflow(t *testing.T) {
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "agent-memory.json")
	evidencePath := filepath.Join(dir, "spec.txt")
	if err := os.WriteFile(evidencePath, []byte("spec v1 content"), 0o644); err != nil {
		t.Fatalf("write evidence file: %v", err)
	}

	// 1. Add upstream claim using -evidence-file.
	var out, errBuf bytes.Buffer
	code := run([]string{
		"add",
		"-file", graphPath,
		"-id", "spec",
		"-statement", "API spec v1",
		"-evidence-file", evidencePath,
		"-author", "spec-bot",
		"-confidence", "0.95",
		"-expiry", "2026-12-13T18:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("add spec failed (%d): %s", code, errBuf.String())
	}

	// 2. Add direct dependent and transitive dependent using -sha256.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"add",
		"-file", graphPath,
		"-id", "policy",
		"-sha256", vestigium.DigestString("policy v1"),
		"-author", "policy-bot",
		"-deps", "spec",
		"-confidence", "0.9",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("add policy failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"add",
		"-file", graphPath,
		"-id", "release",
		"-sha256", vestigium.DigestString("release v1"),
		"-author", "release-bot",
		"-deps", "policy",
		"-confidence", "0.85",
		"-expiry", "2026-12-14T00:00:00Z",
		"-at", "2026-12-13T12:00:00Z",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("add release failed (%d): %s", code, errBuf.String())
	}

	// 3. Query list at 12:30 -> 3 claims, none stale.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"list", "-file", graphPath, "-at", "2026-12-13T12:30:00Z"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("list failed (%d): %s", code, errBuf.String())
	}
	var listResp struct {
		Count  int                     `json:"count"`
		Claims []vestigium.ClaimStatus `json:"claims"`
	}
	if err := json.Unmarshal(out.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if listResp.Count != 3 {
		t.Fatalf("list count = %d, want 3", listResp.Count)
	}

	// 4. Query stale at 18:00 (spec expired) -> all 3 claims stale in order [spec, policy, release].
	out.Reset()
	errBuf.Reset()
	code = run([]string{"stale", "-file", graphPath, "-at", "2026-12-13T18:00:00Z"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("stale at expiry failed (%d): %s", code, errBuf.String())
	}
	var staleResp struct {
		StaleCount        int                          `json:"stale_count"`
		RevalidationQueue []vestigium.RevalidationItem `json:"revalidation_queue"`
	}
	if err := json.Unmarshal(out.Bytes(), &staleResp); err != nil {
		t.Fatalf("decode stale: %v", err)
	}
	if staleResp.StaleCount != 3 {
		t.Fatalf("stale_count = %d, want 3", staleResp.StaleCount)
	}
	if staleResp.RevalidationQueue[0].ClaimID != "spec" || staleResp.RevalidationQueue[1].ClaimID != "policy" || staleResp.RevalidationQueue[2].ClaimID != "release" {
		t.Fatalf("unexpected expiry queue: %+v", staleResp.RevalidationQueue)
	}

	// 5. Revise upstream spec with new evidence + extended expiry -> invalidates policy and release.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"revise",
		"-file", graphPath,
		"-id", "spec",
		"-sha256", vestigium.DigestString("spec v2 content"),
		"-expiry", "2026-12-14T12:00:00Z",
		"-at", "2026-12-13T13:00:00Z",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("revise spec failed (%d): %s", code, errBuf.String())
	}
	var revResp vestigium.ReviseResult
	if err := json.Unmarshal(out.Bytes(), &revResp); err != nil {
		t.Fatalf("decode revise: %v", err)
	}
	if len(revResp.InvalidatedDependents) != 2 {
		t.Fatalf("invalidated = %v, want 2 dependents", revResp.InvalidatedDependents)
	}

	// 6. Inspect provenance of release at 13:00 -> stale with upstream_stale from spec via policy.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"provenance", "-file", graphPath, "-id", "release", "-at", "2026-12-13T13:00:00Z"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("provenance failed (%d): %s", code, errBuf.String())
	}
	var prov vestigium.ProvenanceReport
	if err := json.Unmarshal(out.Bytes(), &prov); err != nil {
		t.Fatalf("decode provenance: %v", err)
	}
	if !prov.Stale || len(prov.Ancestors) != 2 {
		t.Fatalf("unexpected provenance report: %+v", prov)
	}

	// 7. Attempt to introduce a cycle via revise -> fails with exit 1 and preserves file integrity.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"revise",
		"-file", graphPath,
		"-id", "spec",
		"-deps", "release",
		"-at", "2026-12-13T13:05:00Z",
	}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected cycle revise to fail with exit 1, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "cycle") {
		t.Fatalf("expected cycle error message, got %q", errBuf.String())
	}
	if _, err := vestigium.Load(graphPath); err != nil {
		t.Fatalf("graph file corrupted after rejected cycle revise: %v", err)
	}
}

func TestCLIFailureExits(t *testing.T) {
	dir := t.TempDir()
	missingFile := filepath.Join(dir, "nope.json")
	graphFile := filepath.Join(dir, "g.json")

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"no_args", nil, 2},
		{"unknown_cmd", []string{"bogus"}, 2},
		{"demo_extra_arg", []string{"demo", "extra"}, 2},
		{"help_ok", []string{"help"}, 0},
		{"add_missing_flags", []string{"add", "-file", graphFile}, 2},
		{"add_both_digest_flags", []string{"add", "-file", graphFile, "-id", "a", "-author", "u", "-confidence", "0.5", "-expiry", "2026-12-14T00:00:00Z", "-sha256", vestigium.DigestString("x"), "-evidence-file", missingFile}, 2},
		{"add_missing_dep", []string{"add", "-file", graphFile, "-id", "a", "-author", "u", "-confidence", "0.5", "-expiry", "2026-12-14T00:00:00Z", "-sha256", vestigium.DigestString("x"), "-deps", "missing"}, 1},
		{"add_bad_expiry", []string{"add", "-file", graphFile, "-id", "a", "-author", "u", "-confidence", "0.5", "-expiry", "not-a-date", "-sha256", vestigium.DigestString("x")}, 2},
		{"revise_missing_file", []string{"revise", "-file", missingFile, "-id", "a"}, 1},
		{"revise_conflicting_deps", []string{"revise", "-file", graphFile, "-id", "a", "-deps", "b", "-clear-deps"}, 2},
		{"provenance_missing_file", []string{"provenance", "-file", missingFile, "-id", "a"}, 1},
		{"stale_bad_at", []string{"stale", "-file", graphFile, "-at", "bad-time"}, 2},
		{"stale_missing_file", []string{"stale", "-file", missingFile}, 1},
		{"list_missing_file", []string{"list", "-file", missingFile}, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			got := run(tc.args, &out, &errBuf)
			if got != tc.wantCode {
				t.Fatalf("run(%v) = %d, want %d (stdout=%q stderr=%q)", tc.args, got, tc.wantCode, out.String(), errBuf.String())
			}
		})
	}
}

func TestCLIRejectsMissingSnapshotAndZeroTimestamps(t *testing.T) {
	dir := t.TempDir()
	sha := vestigium.DigestString("evidence")

	// Missing snapshot on B in A -> B -> C must fail closed on revise and stale.
	missingSnapPath := filepath.Join(dir, "missing-snap.json")
	missingSnapJSON := `{
  "schema": "vestigium/v1",
  "claims": [
    {"id":"A","evidence_sha256":"` + sha + `","author":"u","dependencies":[],"confidence":0.9,"expiry":"2026-12-14T12:00:00Z","revision":1,"created_at":"2026-12-13T12:00:00Z","updated_at":"2026-12-13T12:00:00Z","stale":false},
    {"id":"B","evidence_sha256":"` + sha + `","author":"u","dependencies":["A"],"confidence":0.9,"expiry":"2026-12-14T12:00:00Z","revision":1,"created_at":"2026-12-13T12:00:00Z","updated_at":"2026-12-13T12:00:00Z","stale":false},
    {"id":"C","evidence_sha256":"` + sha + `","author":"u","dependencies":["B"],"dependency_snapshots":{"B":{"revision":1,"evidence_sha256":"` + sha + `"}},"confidence":0.9,"expiry":"2026-12-14T12:00:00Z","revision":1,"created_at":"2026-12-13T12:00:00Z","updated_at":"2026-12-13T12:00:00Z","stale":false}
  ]
}`
	if err := os.WriteFile(missingSnapPath, []byte(missingSnapJSON), 0o600); err != nil {
		t.Fatalf("write missingSnapJSON: %v", err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"revise", "-file", missingSnapPath, "-id", "A", "-sha256", vestigium.DigestString("v2"), "-at", "2026-12-13T13:00:00Z"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected revise on missing snapshot to fail with exit 1, got %d (stderr=%q)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "missing dependency snapshot") {
		t.Fatalf("expected missing dependency snapshot error, got %q", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"stale", "-file", missingSnapPath, "-at", "2026-12-13T13:00:00Z"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected stale on missing snapshot to fail with exit 1, got %d (stderr=%q)", code, errBuf.String())
	}

	// Missing created_at must also fail closed on load.
	missingCreatedPath := filepath.Join(dir, "missing-created.json")
	missingCreatedJSON := `{"schema":"vestigium/v1","claims":[{"id":"A","evidence_sha256":"` + sha + `","author":"u","dependencies":[],"confidence":0.9,"expiry":"2026-12-14T12:00:00Z","revision":1,"updated_at":"2026-12-13T12:00:00Z","stale":false}]}`
	if err := os.WriteFile(missingCreatedPath, []byte(missingCreatedJSON), 0o600); err != nil {
		t.Fatalf("write missingCreatedJSON: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"list", "-file", missingCreatedPath, "-at", "2026-12-13T13:00:00Z"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected list on missing created_at to fail with exit 1, got %d (stderr=%q)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "created_at") {
		t.Fatalf("expected created_at error, got %q", errBuf.String())
	}
}
