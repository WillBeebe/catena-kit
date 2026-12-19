package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/legatus"
)

func TestCLIDemoEmitsSingleValidAgentReport(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exited %d, stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr for demo, got %q", stderr.String())
	}

	raw := bytes.TrimSpace(stdout.Bytes())
	// Must decode as exactly one valid agent-report/v1 JSON object.
	rep, resultMap, _, errCode, err := legatus.ParseReport(raw)
	if err != nil {
		t.Fatalf("demo stdout is not a valid single agent-report/v1 JSON object (code=%s): %v\nstdout=%s", errCode, err, raw)
	}
	if rep.Schema != "agent-report/v1" || rep.Project != "legatus" || rep.Status != legatus.StatusOK {
		t.Fatalf("unexpected demo report metadata: %+v", rep)
	}
	if verified, ok := resultMap["escaping_verified"].(bool); !ok || !verified {
		t.Fatalf("expected escaping_verified=true in demo result, got %v", resultMap["escaping_verified"])
	}

	// Pipe demo stdout directly into `render -out ... -stdin` to prove round-trip ingestion.
	outHTML := filepath.Join(t.TempDir(), "from-demo.html")
	var rOut, rErr bytes.Buffer
	rCode := run([]string{"render", "-out", outHTML, "-stdin"}, bytes.NewReader(raw), &rOut, &rErr)
	if rCode != exitOK {
		t.Fatalf("render from demo stdin exited %d: stderr=%s", rCode, rErr.String())
	}
	rendered, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("read rendered dashboard: %v", err)
	}
	if !bytes.Contains(rendered, []byte("legatus")) || !bytes.Contains(rendered, []byte("offline-demo")) {
		t.Fatalf("rendered dashboard missing ingested demo report content")
	}
}

func TestCLIRenderFlagsAndFixtures(t *testing.T) {
	tmp := t.TempDir()
	outHTML := filepath.Join(tmp, "dashboard.html")
	selfRepPath := filepath.Join(tmp, "self-report.json")
	fixturesDir := filepath.Join("..", "..", "fixtures")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"render",
		"-o", outHTML,
		"-dir", fixturesDir,
		"-title", "Ecosystem Smoke Test",
		"-dedupe", "first",
		"-self-report", selfRepPath,
	}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("render exited %d: stderr=%s", code, stderr.String())
	}

	htmlBytes, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("read output HTML: %v", err)
	}
	if !bytes.Contains(htmlBytes, []byte("Ecosystem Smoke Test")) {
		t.Errorf("custom title missing from rendered HTML")
	}
	if !bytes.Contains(htmlBytes, []byte("Invalid &amp; Rejected Inputs")) {
		t.Errorf("expected invalid fixture diagnostics in rendered HTML")
	}
	if bytes.Contains(htmlBytes, []byte("<script>alert(1)</script>")) {
		t.Errorf("untrusted script tag leaked unescaped into HTML")
	}

	selfBytes, err := os.ReadFile(selfRepPath)
	if err != nil {
		t.Fatalf("read self-report: %v", err)
	}
	selfRep, _, _, _, err := legatus.ParseReport(selfBytes)
	if err != nil {
		t.Fatalf("self-report is not valid agent-report/v1: %v", err)
	}
	if selfRep.Project != "legatus" || selfRep.Status != legatus.StatusAttention {
		t.Fatalf("unexpected self-report: %+v", selfRep)
	}
}

func TestCLIRenderEmptyState(t *testing.T) {
	outHTML := filepath.Join(t.TempDir(), "empty.html")
	var stdout, stderr bytes.Buffer
	code := run([]string{"render", "-out", outHTML}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("render empty exited %d: stderr=%s", code, stderr.String())
	}
	data, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("read empty HTML: %v", err)
	}
	if !bytes.Contains(data, []byte("No reports ingested")) {
		t.Errorf("expected empty-state message in HTML")
	}
}

func TestCLIValidatePositiveAndNegative(t *testing.T) {
	validFile := filepath.Join("..", "..", "fixtures", "01-nexum-ok.json")
	invalidFile := filepath.Join("..", "..", "fixtures", "06-invalid-report.json")
	dupFile := filepath.Join("..", "..", "fixtures", "04-nexum-collision.json")

	t.Run("valid json output", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", validFile}, strings.NewReader(""), &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("validate valid exited %d: stderr=%s", code, stderr.String())
		}
		var rep legatus.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("validate json stdout parse failed: %v", err)
		}
		if rep.Schema != legatus.SchemaVersion || rep.Project != legatus.ProjectName || rep.Status != legatus.StatusOK {
			t.Fatalf("unexpected validate report: %+v", rep)
		}
	})

	t.Run("invalid fails exit 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", "-format", "text", validFile, invalidFile}, strings.NewReader(""), &stdout, &stderr)
		if code != exitError {
			t.Fatalf("expected exit %d for invalid report, got %d", exitError, code)
		}
		if !strings.Contains(stdout.String(), "INVALID [invalid_status]") {
			t.Fatalf("expected INVALID diagnostic in text output, got %q", stdout.String())
		}
	})

	t.Run("no-duplicates fails exit 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", "-no-duplicates", "-format", "text", validFile, dupFile}, strings.NewReader(""), &stdout, &stderr)
		if code != exitError {
			t.Fatalf("expected exit %d with -no-duplicates, got %d", exitError, code)
		}
		if !strings.Contains(stdout.String(), "DUPLICATE [conflict]") {
			t.Fatalf("expected DUPLICATE diagnostic in text output, got %q", stdout.String())
		}
	})

	t.Run("allow-empty succeeds", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"validate", "-allow-empty"}, strings.NewReader(""), &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0 with -allow-empty, got %d (stderr=%s)", code, stderr.String())
		}
	})
}

func TestCLIFailureExits(t *testing.T) {
	tmp := t.TempDir()
	invalidFile := filepath.Join("..", "..", "fixtures", "06-invalid-report.json")
	strictOut := filepath.Join(tmp, "should-not-exist.html")

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "no args", args: nil, wantCode: exitUsage},
		{name: "unknown subcommand", args: []string{"bogus"}, wantCode: exitUsage},
		{name: "demo extra arg", args: []string{"demo", "extra"}, wantCode: exitUsage},
		{name: "demo bad flag", args: []string{"demo", "-nope"}, wantCode: exitUsage},
		{name: "render missing out", args: []string{"render"}, wantCode: exitUsage},
		{name: "render conflicting out flags", args: []string{"render", "-o", "a.html", "-out", "b.html"}, wantCode: exitUsage},
		{name: "render invalid dedupe", args: []string{"render", "-out", filepath.Join(tmp, "x.html"), "-dedupe", "bogus"}, wantCode: exitUsage},
		{name: "render nonexistent dir", args: []string{"render", "-out", filepath.Join(tmp, "x.html"), "-dir", filepath.Join(tmp, "nope")}, wantCode: exitError},
		{name: "render unwritable out", args: []string{"render", "-out", filepath.Join(tmp, "missing-dir", "x.html")}, wantCode: exitError},
		{name: "render strict rejects invalid", args: []string{"render", "-strict", "-out", strictOut, invalidFile}, wantCode: exitError},
		{name: "validate empty without flag", args: []string{"validate"}, wantCode: exitUsage},
		{name: "validate bad format", args: []string{"validate", "-format", "xml", "-allow-empty"}, wantCode: exitUsage},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if got != tc.wantCode {
				t.Fatalf("args=%v: expected exit %d, got %d (stdout=%q stderr=%q)", tc.args, tc.wantCode, got, stdout.String(), stderr.String())
			}
		})
	}

	if _, err := os.Stat(strictOut); !os.IsNotExist(err) {
		t.Fatalf("strict mode must not write output file %s on rejection", strictOut)
	}
}

func TestCLIRegressionFinding4_RejectOutputAndInputAliases(t *testing.T) {
	tmp := t.TempDir()
	inputPath := filepath.Join(tmp, "report.json")
	original := []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"Keep me intact.","result":{"ok":true}}`)
	if err := os.WriteFile(inputPath, original, 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	t.Run("out equals self-report", func(t *testing.T) {
		same := filepath.Join(tmp, "same-target")
		var stdout, stderr bytes.Buffer
		code := run([]string{"render", "-out", same, "-self-report", same, inputPath}, strings.NewReader(""), &stdout, &stderr)
		if code == exitOK {
			t.Fatalf("expected failure when -out and -self-report point to same path")
		}
		if _, err := os.Stat(same); !os.IsNotExist(err) {
			t.Fatalf("conflicting output target %s must not be created", same)
		}
	})

	t.Run("out equals positional input", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"render", "-out", inputPath, inputPath}, strings.NewReader(""), &stdout, &stderr)
		if code == exitOK {
			t.Fatalf("expected failure when -out aliases input file")
		}
		got, err := os.ReadFile(inputPath)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatalf("input file was modified on alias error")
		}
	})

	t.Run("self-report equals scanned dir input", func(t *testing.T) {
		outHTML := filepath.Join(tmp, "dash.html")
		var stdout, stderr bytes.Buffer
		code := run([]string{"render", "-out", outHTML, "-self-report", inputPath, "-dir", tmp}, strings.NewReader(""), &stdout, &stderr)
		if code == exitOK {
			t.Fatalf("expected failure when -self-report aliases file inside -dir")
		}
		if _, err := os.Stat(outHTML); !os.IsNotExist(err) {
			t.Fatalf("HTML output %s must not be written when -self-report aliases an input", outHTML)
		}
		got, err := os.ReadFile(inputPath)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatalf("dir input file was modified on alias error")
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("out is symlink", func(t *testing.T) {
			victim := filepath.Join(tmp, "victim.txt")
			if err := os.WriteFile(victim, []byte("DO_NOT_OVERWRITE"), 0o600); err != nil {
				t.Fatalf("write victim: %v", err)
			}
			linkOut := filepath.Join(tmp, "link-out.html")
			if err := os.Symlink(victim, linkOut); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{"render", "-out", linkOut, inputPath}, strings.NewReader(""), &stdout, &stderr)
			if code == exitOK {
				t.Fatalf("expected failure when -out is a symlink")
			}
			got, _ := os.ReadFile(victim)
			if string(got) != "DO_NOT_OVERWRITE" {
				t.Fatalf("symlink victim was clobbered")
			}
		})
	}
}

func TestCLIRegressionFinding5_OutputPermissions0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission check")
	}
	tmp := t.TempDir()
	outHTML := filepath.Join(tmp, "dash.html")
	selfRep := filepath.Join(tmp, "self.json")
	validFile := filepath.Join("..", "..", "fixtures", "01-nexum-ok.json")

	var stdout, stderr bytes.Buffer
	code := run([]string{"render", "-out", outHTML, "-self-report", selfRep, validFile}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("render failed: %d stderr=%s", code, stderr.String())
	}
	for _, p := range []string{outHTML, selfRep} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("Stat(%s): %v", p, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s expected mode 0600, got %04o", p, perm)
		}
	}
}

func TestCLIRegressionFindings1And2_StrictDirSymlinkFIFOAndDuplicateKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink/FIFO CLI test")
	}
	scanDir := t.TempDir()
	okFixture, err := filepath.Abs(filepath.Join("..", "..", "fixtures", "01-nexum-ok.json"))
	if err != nil {
		t.Fatalf("abs fixture: %v", err)
	}
	if err := os.Symlink(okFixture, filepath.Join(scanDir, "link.json")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(scanDir, "pipe.json"), 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	// validate -dir must fail quickly without hanging on the idle FIFO and must reject symlink.
	done := make(chan int, 1)
	var vOut, vErr bytes.Buffer
	go func() {
		done <- run([]string{"validate", "-dir", scanDir}, strings.NewReader(""), &vOut, &vErr)
	}()
	select {
	case code := <-done:
		if code != exitError {
			t.Fatalf("validate -dir expected exit %d, got %d (out=%s err=%s)", exitError, code, vOut.String(), vErr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("validate -dir hung on idle FIFO")
	}

	// render -strict -dir must reject symlink & FIFO without writing HTML.
	strictHTML := filepath.Join(t.TempDir(), "strict.html")
	var rOut, rErr bytes.Buffer
	rCode := run([]string{"render", "-strict", "-out", strictHTML, "-dir", scanDir}, strings.NewReader(""), &rOut, &rErr)
	if rCode != exitError {
		t.Fatalf("render -strict -dir expected exit %d, got %d", exitError, rCode)
	}
	if _, err := os.Stat(strictHTML); !os.IsNotExist(err) {
		t.Fatalf("strict mode must not write HTML on unsafe dir entries")
	}

	// validate -stdin with duplicate status keys ("error" then "ok") must fail!
	dupStatus := `{"schema":"agent-report/v1","project":"nexum","status":"error","status":"ok","summary":"masked","result":{}}`
	var dOut, dErr bytes.Buffer
	dCode := run([]string{"validate", "-stdin"}, strings.NewReader(dupStatus), &dOut, &dErr)
	if dCode != exitError {
		t.Fatalf("validate -stdin with duplicate status keys expected exit %d, got %d (out=%s)", exitError, dCode, dOut.String())
	}
}
