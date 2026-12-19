package legatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fixedClock() time.Time {
	return time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
}

func TestParseReportValidAndPrecision(t *testing.T) {
	raw := []byte(`{
		"schema": "agent-report/v1",
		"project": "probatio",
		"status": "ok",
		"summary": "All 12 deterministic invariants passed.",
		"result": {
			"large_id": 9007199254740993,
			"passed": true,
			"nested": {"b": 2, "a": 1}
		},
		"extra_meta": "recorded"
	}`)

	rep, resultMap, extraKeys, code, err := ParseReport(raw)
	if err != nil {
		t.Fatalf("ParseReport failed: code=%s err=%v", code, err)
	}
	if rep.Schema != SchemaVersion || rep.Project != "probatio" || rep.Status != StatusOK {
		t.Fatalf("unexpected report fields: %+v", rep)
	}
	if len(extraKeys) != 1 || extraKeys[0] != "extra_meta" {
		t.Fatalf("expected extra_meta key, got %v", extraKeys)
	}
	num, ok := resultMap["large_id"].(json.Number)
	if !ok || num.String() != "9007199254740993" {
		t.Fatalf("expected json.Number 9007199254740993, got %T %v", resultMap["large_id"], resultMap["large_id"])
	}
}

func TestParseReportInvalidCases(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantCode InvalidCode
	}{
		{name: "empty", input: "   \n\t ", wantCode: InvalidCodeEmpty},
		{name: "malformed json", input: `{"schema":`, wantCode: InvalidCodeInvalidJSON},
		{name: "top level array", input: `[]`, wantCode: InvalidCodeInvalidJSON},
		{name: "top level null", input: `null`, wantCode: InvalidCodeInvalidJSON},
		{name: "trailing object", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":"ok","result":{}} {"extra":1}`, wantCode: InvalidCodeTrailingData},
		{name: "trailing garbage", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":"ok","result":{}} garbage`, wantCode: InvalidCodeTrailingData},
		{name: "missing schema", input: `{"project":"a","status":"ok","summary":"ok","result":{}}`, wantCode: InvalidCodeInvalidSchema},
		{name: "wrong schema", input: `{"schema":"agent-report/v99","project":"a","status":"ok","summary":"ok","result":{}}`, wantCode: InvalidCodeInvalidSchema},
		{name: "non-string schema", input: `{"schema":123,"project":"a","status":"ok","summary":"ok","result":{}}`, wantCode: InvalidCodeInvalidType},
		{name: "missing project", input: `{"schema":"agent-report/v1","status":"ok","summary":"ok","result":{}}`, wantCode: InvalidCodeMissingField},
		{name: "blank project", input: `{"schema":"agent-report/v1","project":"   ","status":"ok","summary":"ok","result":{}}`, wantCode: InvalidCodeMissingField},
		{name: "non-string project", input: `{"schema":"agent-report/v1","project":42,"status":"ok","summary":"ok","result":{}}`, wantCode: InvalidCodeInvalidType},
		{name: "missing status", input: `{"schema":"agent-report/v1","project":"a","summary":"ok","result":{}}`, wantCode: InvalidCodeInvalidStatus},
		{name: "invalid status", input: `{"schema":"agent-report/v1","project":"a","status":"warn","summary":"ok","result":{}}`, wantCode: InvalidCodeInvalidStatus},
		{name: "non-string status", input: `{"schema":"agent-report/v1","project":"a","status":true,"summary":"ok","result":{}}`, wantCode: InvalidCodeInvalidType},
		{name: "missing summary", input: `{"schema":"agent-report/v1","project":"a","status":"ok","result":{}}`, wantCode: InvalidCodeMissingField},
		{name: "blank summary", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":" \n ","result":{}}`, wantCode: InvalidCodeMissingField},
		{name: "non-string summary", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":["a"],"result":{}}`, wantCode: InvalidCodeInvalidType},
		{name: "missing result", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":"ok"}`, wantCode: InvalidCodeInvalidResult},
		{name: "null result", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":"ok","result":null}`, wantCode: InvalidCodeInvalidResult},
		{name: "array result", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":"ok","result":[1,2]}`, wantCode: InvalidCodeInvalidResult},
		{name: "string result", input: `{"schema":"agent-report/v1","project":"a","status":"ok","summary":"ok","result":"nope"}`, wantCode: InvalidCodeInvalidResult},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, gotCode, err := ParseReport([]byte(tc.input))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if gotCode != tc.wantCode {
				t.Fatalf("expected code %q, got %q (err=%v)", tc.wantCode, gotCode, err)
			}
		})
	}
}

func TestIngestDuplicatesAndDedupePolicies(t *testing.T) {
	inputs := []Input{
		{
			Source: "a1.json",
			Data:   []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"first","result":{"v":1}}`),
		},
		{
			// Whitespace/key order differs, canonical payload matches a1.json exactly.
			Source: "a2-exact.json",
			Data:   []byte(`{"result":{"v":1},"summary":"first","status":"ok","project":"nexum","schema":"agent-report/v1"}`),
		},
		{
			// Same project (different casing) with conflicting payload.
			Source: "a3-conflict.json",
			Data:   []byte(`{"schema":"agent-report/v1","project":"Nexum","status":"error","summary":"third","result":{"v":2}}`),
		},
		{
			Source: "b1.json",
			Data:   []byte(`{"schema":"agent-report/v1","project":"forum","status":"ok","summary":"healthy","result":{}}`),
		},
	}

	t.Run("keep", func(t *testing.T) {
		data := Ingest(inputs, Options{Dedupe: DedupeKeep, Now: fixedClock})
		if data.Counts.Valid != 4 || data.Counts.Displayed != 4 || data.Counts.UniqueProjects != 2 {
			t.Fatalf("unexpected counts: %+v", data.Counts)
		}
		if data.Counts.Duplicates != 2 || data.Counts.ExactDuplicates != 1 || data.Counts.ConflictingDuplicates != 1 {
			t.Fatalf("unexpected duplicate counts: %+v", data.Counts)
		}
		if !data.Reports[0].HasLaterDuplicate {
			t.Fatalf("expected first nexum report to flag HasLaterDuplicate")
		}
		if data.Reports[1].DuplicateKind != DuplicateExact || data.Reports[1].DuplicateOfIndex != 1 {
			t.Fatalf("expected input #2 to be exact duplicate of #1, got %+v", data.Reports[1])
		}
		if data.Reports[2].DuplicateKind != DuplicateConflict || data.Reports[2].DuplicateOfIndex != 1 {
			t.Fatalf("expected input #3 to be conflicting duplicate of #1, got %+v", data.Reports[2])
		}
		if data.FleetStatus != FleetError {
			t.Fatalf("expected FleetError, got %s", data.FleetStatus)
		}
	})

	t.Run("first", func(t *testing.T) {
		data := Ingest(inputs, Options{Dedupe: DedupeFirst, Now: fixedClock})
		if data.Counts.Displayed != 2 || len(data.Reports) != 2 {
			t.Fatalf("expected 2 displayed reports, got %d", data.Counts.Displayed)
		}
		if len(data.SkippedDuplicates) != 2 {
			t.Fatalf("expected 2 skipped duplicates, got %d", len(data.SkippedDuplicates))
		}
		if data.Reports[0].Provenance.Source != "a1.json" || data.Reports[1].Provenance.Source != "b1.json" {
			t.Fatalf("unexpected retained sources: %s, %s", data.Reports[0].Provenance.Source, data.Reports[1].Provenance.Source)
		}
		htmlBytes, err := RenderHTMLBytes(data)
		if err != nil {
			t.Fatalf("RenderHTMLBytes failed: %v", err)
		}
		if !bytes.Contains(htmlBytes, []byte("Deduplicated Reports")) || !bytes.Contains(htmlBytes, []byte("a2-exact.json")) {
			t.Fatalf("expected skipped duplicates provenance section in rendered HTML")
		}
	})

	t.Run("last", func(t *testing.T) {
		data := Ingest(inputs, Options{Dedupe: DedupeLast, Now: fixedClock})
		if data.Counts.Displayed != 2 || len(data.Reports) != 2 {
			t.Fatalf("expected 2 displayed reports, got %d", data.Counts.Displayed)
		}
		if data.Reports[0].Provenance.Source != "a3-conflict.json" || data.Reports[1].Provenance.Source != "b1.json" {
			t.Fatalf("unexpected retained sources for last policy: %s, %s", data.Reports[0].Provenance.Source, data.Reports[1].Provenance.Source)
		}
		if len(data.SkippedDuplicates) != 2 {
			t.Fatalf("expected 2 skipped duplicates, got %d", len(data.SkippedDuplicates))
		}
	})
}

func TestEscapingUntrustedContentAcrossAllFields(t *testing.T) {
	xssScript := `<script>alert("owned")</script>`
	xssImg := `<img src=x onerror=alert(1)>`
	xssAttrBreak := `"><svg onload=alert(2)>`
	xssTagBreak := `</pre></details><script>evil()</script>`

	inputs := []Input{
		{
			Source: `reports/` + xssScript + `.json`,
			Data: []byte(`{
				"schema": "agent-report/v1",
				"project": "evil-<script>alert(\"owned\")</script>",
				"status": "attention",
				"summary": "Summary with <img src=x onerror=alert(1)> and \"><svg onload=alert(2)>",
				"result": {
					"<script>bad_key</script>": "</pre></details><script>evil()</script>",
					"nested": ["<iframe src=\"https://evil.example\"></iframe>"]
				}
			}`),
		},
		{
			Source: `broken/` + xssAttrBreak + `.json`,
			Data:   []byte(`not json ` + xssScript + ` ` + xssImg),
		},
	}

	data := Ingest(inputs, Options{
		Title:  `Console ` + xssScript,
		Dedupe: DedupeKeep,
		Now:    fixedClock,
	})
	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		t.Fatalf("RenderHTMLBytes failed: %v", err)
	}
	doc := string(htmlBytes)

	// None of the injected raw tags may appear unescaped anywhere in the rendered HTML.
	forbidden := []string{
		xssScript,
		xssImg,
		xssTagBreak,
		`<svg onload=alert(2)>`,
		`<script>evil()</script>`,
		`<script>bad_key</script>`,
		`<iframe src="https://evil.example">`,
		`<iframe src=\"https://evil.example\">`,
	}
	for _, needle := range forbidden {
		if strings.Contains(doc, needle) {
			t.Errorf("rendered HTML contains unescaped untrusted markup: %q", needle)
		}
	}

	// Verify only our single static <script> block exists in the entire HTML document.
	if got := strings.Count(doc, "<script>"); got != 1 {
		t.Errorf("expected exactly 1 static <script> tag, got %d", got)
	}
	if got := strings.Count(doc, "</script>"); got != 1 {
		t.Errorf("expected exactly 1 static </script> tag, got %d", got)
	}

	// Confirm escaped text is preserved for operator visibility.
	if !strings.Contains(doc, "&lt;script&gt;alert") {
		t.Errorf("expected escaped script text to be visible in HTML")
	}
	if !strings.Contains(doc, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("expected escaped img tag to be visible in HTML")
	}
}

func TestDashboardSecurityInvariantsAndCSPHash(t *testing.T) {
	data := Ingest(SyntheticDemoInputs(), Options{Now: fixedClock})
	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		t.Fatalf("RenderHTMLBytes failed: %v", err)
	}
	doc := string(htmlBytes)

	// Extract CSP content attribute and unescape HTML entities.
	reCSP := regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]+)">`)
	m := reCSP.FindStringSubmatch(doc)
	if len(m) != 2 {
		t.Fatalf("missing Content-Security-Policy meta tag")
	}
	csp := html.UnescapeString(m[1])
	if !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("CSP must enforce default-src 'none', got %q", csp)
	}

	// Verify exact SHA-256 hash for inline <style> and <script> blocks matches CSP.
	for _, pair := range []struct {
		directive string
		openTag   string
		closeTag  string
	}{
		{directive: "style-src", openTag: "<style>", closeTag: "</style>"},
		{directive: "script-src", openTag: "<script>", closeTag: "</script>"},
	} {
		start := strings.Index(doc, pair.openTag)
		end := strings.Index(doc, pair.closeTag)
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("missing %s...%s block", pair.openTag, pair.closeTag)
		}
		body := doc[start+len(pair.openTag) : end]
		sum := sha256.Sum256([]byte(body))
		wantToken := pair.directive + " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !strings.Contains(csp, wantToken) {
			t.Errorf("CSP %q missing exact hash token %q", csp, wantToken)
		}
	}

	// Verify static script uses no dangerous DOM sinks.
	scriptStart := strings.Index(doc, "<script>")
	scriptEnd := strings.Index(doc, "</script>")
	scriptBody := doc[scriptStart+len("<script>") : scriptEnd]
	for _, sink := range []string{"innerHTML", "outerHTML", "document.write", "insertAdjacentHTML", "eval(", "fetch(", "XMLHttpRequest"} {
		if strings.Contains(scriptBody, sink) {
			t.Errorf("inline filter script must not use %q", sink)
		}
	}

	// Verify zero external assets or network references in template output.
	for _, ext := range []string{"<link ", "<script src", "<img ", "url(http", "https://", "http://"} {
		if strings.Contains(doc, ext) {
			t.Errorf("standalone dashboard must not contain external asset reference %q", ext)
		}
	}
}

func TestNoUnsafeTemplateTypesInGoSources(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	forbidden := []string{"template.HTML(", "template.JS(", "template.CSS(", "template.URL(", "template.HTMLAttr(", "template.Srcset("}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("ReadFile %s: %v", e.Name(), err)
		}
		for _, tok := range forbidden {
			if bytes.Contains(src, []byte(tok)) {
				t.Errorf("source file %s contains forbidden raw template cast %q", e.Name(), tok)
			}
		}
	}
}

func TestEmptyDataAndAllInvalidStates(t *testing.T) {
	t.Run("zero inputs", func(t *testing.T) {
		data := Ingest(nil, Options{Now: fixedClock})
		if data.FleetStatus != FleetEmpty || data.Counts.TotalInputs != 0 {
			t.Fatalf("expected empty fleet, got status=%s counts=%+v", data.FleetStatus, data.Counts)
		}
		htmlBytes, err := RenderHTMLBytes(data)
		if err != nil {
			t.Fatalf("RenderHTMLBytes: %v", err)
		}
		if !bytes.Contains(htmlBytes, []byte("No reports ingested")) {
			t.Errorf("expected empty-state guidance in rendered HTML")
		}
	})

	t.Run("all invalid inputs", func(t *testing.T) {
		data := Ingest([]Input{
			{Source: "bad1.json", Data: []byte(`{broken`)},
			{Source: "missing.json", Err: errors.New("no such file")},
		}, Options{Now: fixedClock})
		if data.FleetStatus != FleetAttention || data.Counts.Invalid != 2 || data.Counts.Valid != 0 {
			t.Fatalf("unexpected all-invalid state: status=%s counts=%+v", data.FleetStatus, data.Counts)
		}
		htmlBytes, err := RenderHTMLBytes(data)
		if err != nil {
			t.Fatalf("RenderHTMLBytes: %v", err)
		}
		if !bytes.Contains(htmlBytes, []byte("No valid reports to display")) || !bytes.Contains(htmlBytes, []byte("Invalid &amp; Rejected Inputs")) {
			t.Errorf("expected all-invalid diagnostics in rendered HTML")
		}
	})
}

func TestSizeLimitRejection(t *testing.T) {
	oversized := bytes.Repeat([]byte("a"), 256)
	data := Ingest([]Input{{Source: "big.json", Data: oversized}}, Options{
		MaxInputBytes: 64,
		Now:           fixedClock,
	})
	if data.Counts.Invalid != 1 || data.Invalid[0].Code != InvalidCodeTooLarge {
		t.Fatalf("expected too_large invalid code, got %+v", data.Invalid)
	}
}

func TestDemoReportRoundTripIngestion(t *testing.T) {
	rep, err := RunDemo()
	if err != nil {
		t.Fatalf("RunDemo failed: %v", err)
	}
	if rep.Schema != SchemaVersion || rep.Project != ProjectName || rep.Status != StatusOK {
		t.Fatalf("unexpected demo report header: %+v", rep)
	}
	if strings.TrimSpace(rep.Summary) == "" {
		t.Fatalf("demo report summary must not be empty")
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal demo report: %v", err)
	}

	// Re-ingest Legatus's own demo JSON report into Legatus!
	data := Ingest([]Input{{Source: "legatus-demo.json", Data: raw}}, Options{Now: fixedClock})
	if data.Counts.Valid != 1 || data.Counts.Invalid != 0 || data.Counts.OK != 1 {
		t.Fatalf("demo report failed re-ingestion: %+v invalid=%+v", data.Counts, data.Invalid)
	}
	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		t.Fatalf("RenderHTMLBytes on demo report: %v", err)
	}
	if !bytes.Contains(htmlBytes, []byte("offline-demo")) || !bytes.Contains(htmlBytes, []byte("legatus")) {
		t.Errorf("rendered HTML missing demo report fields")
	}
}

func TestFixturesDirectoryEndToEnd(t *testing.T) {
	files, err := CollectDirJSONFiles("fixtures")
	if err != nil {
		t.Fatalf("CollectDirJSONFiles(fixtures): %v", err)
	}
	if len(files) < 6 {
		t.Fatalf("expected at least 6 fixture files, got %d", len(files))
	}

	data := IngestFiles(files, Options{Now: fixedClock})
	if data.Counts.TotalInputs != 6 || data.Counts.Valid != 5 || data.Counts.Invalid != 1 || data.Counts.Duplicates != 1 {
		t.Fatalf("unexpected fixture counts: %+v", data.Counts)
	}
	if data.FleetStatus != FleetError {
		t.Fatalf("expected FleetError from fixtures (speculum error), got %s", data.FleetStatus)
	}

	outPath := filepath.Join(t.TempDir(), "fixtures-dashboard.html")
	htmlBytes, err := RenderHTMLFile(outPath, data)
	if err != nil {
		t.Fatalf("RenderHTMLFile: %v", err)
	}
	diskBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", outPath, err)
	}
	if !bytes.Equal(htmlBytes, diskBytes) {
		t.Fatalf("written file bytes differ from returned HTML bytes")
	}
	if bytes.Contains(diskBytes, []byte("<script>alert(1)</script>")) {
		t.Errorf("fixture XSS payload was not escaped in %s", outPath)
	}
	if bytes.Contains(diskBytes, []byte("<img src=x onerror=alert('xss')>")) {
		t.Errorf("fixture img XSS payload was not escaped in %s", outPath)
	}
}

func TestRenderHTMLFileErrors(t *testing.T) {
	data := Ingest(nil, Options{Now: fixedClock})
	if _, err := RenderHTMLFile("", data); err == nil {
		t.Fatalf("expected error for empty output path")
	}
	missingDir := filepath.Join(t.TempDir(), "does-not-exist", "dash.html")
	if _, err := RenderHTMLFile(missingDir, data); err == nil {
		t.Fatalf("expected error for nonexistent output parent directory")
	}
}

func TestRegressionFinding1_RejectSymlinksAndFIFOsInDirAndFileScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink/FIFO regression test")
	}

	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret-outside.json")
	secretContent := []byte(`{"schema":"agent-report/v1","project":"secret-proj","status":"ok","summary":"SHOULD_NEVER_APPEAR","result":{"token":"TOP_SECRET_123"}}`)
	if err := os.WriteFile(outsideSecret, secretContent, 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}
	outsideInvalid := filepath.Join(outsideDir, "secret-raw.txt")
	if err := os.WriteFile(outsideInvalid, []byte("PRIVATE_EXCERPT_DO_NOT_LEAK"), 0o600); err != nil {
		t.Fatalf("write outside invalid: %v", err)
	}

	scanDir := t.TempDir()
	goodPath := filepath.Join(scanDir, "01-good.json")
	if err := os.WriteFile(goodPath, []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"Healthy local report.","result":{"ok":true}}`), 0o600); err != nil {
		t.Fatalf("write good report: %v", err)
	}
	linkValid := filepath.Join(scanDir, "02-link-valid.json")
	if err := os.Symlink(outsideSecret, linkValid); err != nil {
		t.Fatalf("symlink valid: %v", err)
	}
	linkInvalid := filepath.Join(scanDir, "03-link-invalid.json")
	if err := os.Symlink(outsideInvalid, linkInvalid); err != nil {
		t.Fatalf("symlink invalid: %v", err)
	}
	fifoPath := filepath.Join(scanDir, "04-pipe.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	// CollectDirJSONFiles must only return the regular file.
	regularPaths, err := CollectDirJSONFiles(scanDir)
	if err != nil {
		t.Fatalf("CollectDirJSONFiles failed: %v", err)
	}
	if len(regularPaths) != 1 || filepath.Base(regularPaths[0]) != "01-good.json" {
		t.Fatalf("expected only 01-good.json, got %v", regularPaths)
	}

	// ReadDirInputs must reject symlinks and idle FIFO promptly without hanging or leaking contents.
	done := make(chan []Input, 1)
	errCh := make(chan error, 1)
	go func() {
		ins, err := ReadDirInputs(scanDir, DefaultMaxInputBytes)
		if err != nil {
			errCh <- err
			return
		}
		done <- ins
	}()

	var inputs []Input
	select {
	case err := <-errCh:
		t.Fatalf("ReadDirInputs failed: %v", err)
	case inputs = <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("ReadDirInputs hung on idle FIFO")
	}

	data := Ingest(inputs, Options{Now: fixedClock})
	if data.Counts.Valid != 1 || data.Counts.Invalid != 3 {
		t.Fatalf("expected 1 valid and 3 unsafe invalid entries, got %+v", data.Counts)
	}
	for _, inv := range data.Invalid {
		if inv.Code != InvalidCodeUnsafeFile {
			t.Errorf("expected unsafe_file for %s, got %s (%s)", inv.Provenance.Source, inv.Code, inv.Message)
		}
		if inv.RawSnippet != "" {
			t.Errorf("unsafe file %s must not expose raw snippet, got %q", inv.Provenance.Source, inv.RawSnippet)
		}
	}

	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		t.Fatalf("RenderHTMLBytes: %v", err)
	}
	for _, leaked := range []string{"SHOULD_NEVER_APPEAR", "TOP_SECRET_123", "PRIVATE_EXCERPT_DO_NOT_LEAK"} {
		if bytes.Contains(htmlBytes, []byte(leaked)) {
			t.Errorf("rendered HTML leaked outside symlink content %q", leaked)
		}
	}

	// Direct ReadFileInput on symlink and FIFO must also fail cleanly without opening/blocking.
	for _, badPath := range []string{linkValid, fifoPath} {
		in := ReadFileInput(badPath, DefaultMaxInputBytes)
		if in.Err == nil {
			t.Errorf("ReadFileInput(%s) expected error, got nil", badPath)
		}
		d := Ingest([]Input{in}, Options{Now: fixedClock})
		if d.Counts.Invalid != 1 || d.Invalid[0].Code != InvalidCodeUnsafeFile {
			t.Errorf("ReadFileInput(%s) expected unsafe_file, got %+v", badPath, d.Invalid)
		}
	}
}

func TestRegressionFinding2_RejectDuplicateKeysAndInvalidUTF8(t *testing.T) {
	cases := []struct {
		name     string
		raw      []byte
		wantCode InvalidCode
	}{
		{
			name:     "duplicate top-level status hides error",
			raw:      []byte(`{"schema":"agent-report/v1","project":"nexum","status":"error","status":"ok","summary":"masked","result":{}}`),
			wantCode: InvalidCodeDuplicateKey,
		},
		{
			name:     "case-variant top-level envelope key",
			raw:      []byte(`{"schema":"agent-report/v1","project":"nexum","Status":"error","status":"ok","summary":"ambiguous","result":{}}`),
			wantCode: InvalidCodeDuplicateKey,
		},
		{
			name:     "duplicate nested key inside result",
			raw:      []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"dup nested","result":{"a":1,"nested":{"k":true,"k":false}}}`),
			wantCode: InvalidCodeDuplicateKey,
		},
		{
			name:     "duplicate key in object inside array",
			raw:      []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"dup in array","result":{"items":[{"id":1,"id":2}]}}`),
			wantCode: InvalidCodeDuplicateKey,
		},
		{
			name:     "invalid UTF-8 bytes in summary",
			raw:      append([]byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"bad `), append([]byte{0xff, 0xfe}, []byte(` utf8","result":{}}`)...)...),
			wantCode: InvalidCodeInvalidUTF8,
		},
		{
			name:     "unpaired high surrogate escape",
			raw:      []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"bad \uD800 surrogate","result":{}}`),
			wantCode: InvalidCodeInvalidUTF8,
		},
		{
			name:     "unpaired low surrogate escape",
			raw:      []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"bad \uDC00 surrogate","result":{}}`),
			wantCode: InvalidCodeInvalidUTF8,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, code, err := ParseReport(tc.raw)
			if err == nil {
				t.Fatalf("expected rejection for %s, got nil", tc.name)
			}
			if code != tc.wantCode {
				t.Fatalf("expected code %q, got %q (err=%v)", tc.wantCode, code, err)
			}
		})
	}

	// Valid UTF-16 surrogate pair (grinning face emoji) must still be accepted.
	validPair := []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"Valid pair \uD83D\uDE00","result":{"ok":true}}`)
	if _, _, _, code, err := ParseReport(validPair); err != nil {
		t.Fatalf("valid surrogate pair unexpectedly rejected: code=%s err=%v", code, err)
	}
}

func TestRegressionFinding3_DepthBoundsCompactFallbackAndSkipFormatting(t *testing.T) {
	wrapNested := func(depth int) []byte {
		var b strings.Builder
		b.WriteString(`{"schema":"agent-report/v1","project":"deep","status":"ok","summary":"nested","result":{"a":`)
		for i := 0; i < depth; i++ {
			b.WriteByte('[')
		}
		b.WriteByte('0')
		for i := 0; i < depth; i++ {
			b.WriteByte(']')
		}
		b.WriteString(`}}`)
		return []byte(b.String())
	}

	// 128 and 256 nested arrays must be rejected immediately by depth bound.
	for _, depth := range []int{128, 256} {
		raw := wrapNested(depth)
		_, _, _, code, err := ParseReport(raw)
		if err == nil || code != InvalidCodeTooDeep {
			t.Fatalf("depth %d: expected %q, got code=%q err=%v", depth, InvalidCodeTooDeep, code, err)
		}
	}

	// Within depth bound (e.g., 28 arrays) with a tight MaxPrettyBytes cap, formatting falls back to compact JSON.
	withinDepth := wrapNested(28)
	data := Ingest([]Input{{Source: "nested.json", Data: withinDepth}}, Options{
		MaxPrettyBytes: 128,
		Now:            fixedClock,
	})
	if data.Counts.Valid != 1 {
		t.Fatalf("expected depth-28 report to be valid, invalid=%+v", data.Invalid)
	}
	if strings.Contains(data.Reports[0].ResultPrettyJSON, "\n") {
		t.Fatalf("expected compact JSON fallback when indented size exceeds MaxPrettyBytes, got %q", data.Reports[0].ResultPrettyJSON)
	}
	if len(data.Reports[0].EvidenceFields) != 1 || strings.Contains(data.Reports[0].EvidenceFields[0].Value, "\n") {
		t.Fatalf("expected compact field fallback, got %+v", data.Reports[0].EvidenceFields)
	}

	// SkipFormatting (used by validate) must skip all pretty-printing and evidence field building.
	valData := Ingest([]Input{{Source: "nested.json", Data: withinDepth}}, Options{
		SkipFormatting: true,
		Now:            fixedClock,
	})
	if valData.Counts.Valid != 1 {
		t.Fatalf("expected valid report in SkipFormatting mode")
	}
	if valData.Reports[0].ResultPrettyJSON != "" || len(valData.Reports[0].EvidenceFields) != 0 || valData.Reports[0].SearchIndex != "" {
		t.Fatalf("SkipFormatting must omit pretty JSON, evidence fields, and search index")
	}
}

func TestRegressionFinding5_RenderHTMLFilePreserves0600Permissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix file mode check")
	}
	outPath := filepath.Join(t.TempDir(), "private-dash.html")
	data := Ingest(nil, Options{Now: fixedClock})
	if _, err := RenderHTMLFile(outPath, data); err != nil {
		t.Fatalf("RenderHTMLFile: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("Stat(%s): %v", outPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected owner-only mode 0600, got %04o", perm)
	}
}

func TestRegressionFinding6_DedupeLastCountsConsistentWithRetained(t *testing.T) {
	f01, err := os.ReadFile(filepath.Join("fixtures", "01-nexum-ok.json"))
	if err != nil {
		t.Fatalf("read 01: %v", err)
	}
	f04, err := os.ReadFile(filepath.Join("fixtures", "04-nexum-collision.json"))
	if err != nil {
		t.Fatalf("read 04: %v", err)
	}

	inputs := []Input{
		{Source: "01-nexum-ok.json", Data: f01},
		{Source: "04-first.json", Data: f04},
		{Source: "04-second.json", Data: f04},
	}

	data := Ingest(inputs, Options{Dedupe: DedupeLast, Now: fixedClock})
	if data.Counts.Valid != 3 || data.Counts.Displayed != 1 || data.Counts.Duplicates != 2 {
		t.Fatalf("unexpected counts: %+v", data.Counts)
	}
	if data.Counts.ExactDuplicates != 1 || data.Counts.ConflictingDuplicates != 1 {
		t.Fatalf("expected 1 exact and 1 conflict relative to retained #3, got exact=%d conflict=%d",
			data.Counts.ExactDuplicates, data.Counts.ConflictingDuplicates)
	}
	if len(data.SkippedDuplicates) != 2 {
		t.Fatalf("expected 2 skipped duplicates, got %d", len(data.SkippedDuplicates))
	}
	if data.SkippedDuplicates[0].DuplicateKind != DuplicateConflict || data.SkippedDuplicates[0].RetainedIndex != 3 {
		t.Fatalf("expected skipped[0] conflict of #3, got %+v", data.SkippedDuplicates[0])
	}
	if data.SkippedDuplicates[1].DuplicateKind != DuplicateExact || data.SkippedDuplicates[1].RetainedIndex != 3 {
		t.Fatalf("expected skipped[1] exact of #3, got %+v", data.SkippedDuplicates[1])
	}
}
