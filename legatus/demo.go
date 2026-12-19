package legatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// DemoResult describes the structured evidence emitted by legatus demo.
type DemoResult struct {
	Mode              string         `json:"mode"`
	TotalInputs       int            `json:"total_inputs"`
	ValidReports      int            `json:"valid_reports"`
	UniqueProjects    int            `json:"unique_projects"`
	DuplicateReports  int            `json:"duplicate_reports"`
	InvalidReports    int            `json:"invalid_reports"`
	StatusCounts      map[string]int `json:"status_counts"`
	DashboardBytes    int            `json:"dashboard_bytes"`
	DashboardSHA256   string         `json:"dashboard_sha256"`
	EscapingVerified  bool           `json:"escaping_verified"`
	Projects          []string       `json:"projects"`
	FleetStatus       FleetStatus    `json:"fleet_status"`
	NoExternalNetwork bool           `json:"no_external_network"`
}

// SyntheticDemoInputs returns deterministic offline synthetic inputs covering
// ok, attention, error, duplicate collision, untrusted XSS payload, and invalid JSON.
func SyntheticDemoInputs() []Input {
	return []Input{
		{
			Source: "synthetic/nexum-ok.json",
			Data: []byte(`{
  "schema": "agent-report/v1",
  "project": "nexum",
  "status": "ok",
  "summary": "Adjudicated 2 disputed handoffs with deterministic policy quorum.",
  "result": {
    "cases_reviewed": 2,
    "upheld": 2,
    "overturned": 0,
    "deterministic": true
  }
}`),
		},
		{
			Source: "synthetic/concordia-attention.json",
			Data: []byte(`{
  "schema": "agent-report/v1",
  "project": "concordia",
  "status": "attention",
  "summary": "Reconciled 3 policy rules; 1 optional fallback rule awaits operator sign-off.",
  "result": {
    "rules_checked": 3,
    "pending_signoff": 1,
    "conflict_free": true
  }
}`),
		},
		{
			Source: "synthetic/speculum-error.json",
			Data: []byte(`{
  "schema": "agent-report/v1",
  "project": "speculum",
  "status": "error",
  "summary": "Independent reproduction detected digest mismatch on artifact build-42.",
  "result": {
    "artifact": "build-42",
    "expected_sha256": "e3b0c44298fc1c149afbf4c8996fb924",
    "observed_sha256": "9f86d081884c7d659a2feaa0c55ad015",
    "reproducible": false
  }
}`),
		},
		{
			Source: "synthetic/nexum-collision.json",
			Data: []byte(`{
  "schema": "agent-report/v1",
  "project": "nexum",
  "status": "attention",
  "summary": "Second Nexum run flagged an appeal awaiting witness evidence.",
  "result": {
    "cases_reviewed": 1,
    "pending_witness": true
  }
}`),
		},
		{
			Source: "synthetic/untrusted-xss.json",
			Data: []byte(`{
  "schema": "agent-report/v1",
  "project": "vestigium",
  "status": "ok",
  "summary": "Audited untrusted log entry <script>alert('xss')</script> safely.",
  "result": {
    "payload": "<img src=x onerror=alert(1)>",
    "probe": "\"><svg onload=alert(1)>"
  }
}`),
		},
		{
			Source: "synthetic/broken-input.json",
			Data:   []byte(`{"schema":"agent-report/v1","project":"posta","status":"unknown_status","summary":"Broken status","result":{}}`),
		},
	}
}

// RunDemo executes an offline in-memory end-to-end verification of Legatus
// against synthetic multi-project inputs and returns Legatus's own valid
// agent-report/v1 Report suitable for direct ingestion into another Legatus run.
func RunDemo() (Report, error) {
	fixedTime := func() time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	data := Ingest(SyntheticDemoInputs(), Options{
		Title:  "Legatus Offline Demo Dashboard",
		Dedupe: DedupeKeep,
		Now:    fixedTime,
	})

	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		return Report{}, fmt.Errorf("render demo dashboard: %w", err)
	}

	// Verify that untrusted XSS markers from synthetic/untrusted-xss.json were escaped.
	escapingOK := !bytes.Contains(htmlBytes, []byte("<script>alert('xss')</script>")) &&
		!bytes.Contains(htmlBytes, []byte("<img src=x onerror=alert(1)>")) &&
		!bytes.Contains(htmlBytes, []byte("<svg onload=alert(1)>")) &&
		bytes.Contains(htmlBytes, []byte("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"))

	sum := sha256.Sum256(htmlBytes)
	res := DemoResult{
		Mode:             "offline-demo",
		TotalInputs:      data.Counts.TotalInputs,
		ValidReports:     data.Counts.Valid,
		UniqueProjects:   data.Counts.UniqueProjects,
		DuplicateReports: data.Counts.Duplicates,
		InvalidReports:   data.Counts.Invalid,
		StatusCounts: map[string]int{
			string(StatusOK):        data.Counts.OK,
			string(StatusAttention): data.Counts.Attention,
			string(StatusError):     data.Counts.Error,
		},
		DashboardBytes:    len(htmlBytes),
		DashboardSHA256:   hex.EncodeToString(sum[:]),
		EscapingVerified:  escapingOK,
		Projects:          data.Projects,
		FleetStatus:       data.FleetStatus,
		NoExternalNetwork: true,
	}

	rawResult, err := json.Marshal(res)
	if err != nil {
		return Report{}, fmt.Errorf("marshal demo result: %w", err)
	}

	status := StatusOK
	summary := fmt.Sprintf(
		"Rendered offline operator dashboard (%d bytes) from %d synthetic inputs (%d valid across %d projects, %d duplicate, %d invalid) with HTML escaping verified.",
		len(htmlBytes),
		data.Counts.TotalInputs,
		data.Counts.Valid,
		data.Counts.UniqueProjects,
		data.Counts.Duplicates,
		data.Counts.Invalid,
	)
	if !escapingOK {
		status = StatusError
		summary = "Offline demo failed HTML escaping self-check on untrusted synthetic content."
	}

	return Report{
		Schema:  SchemaVersion,
		Project: ProjectName,
		Status:  status,
		Summary: summary,
		Result:  json.RawMessage(rawResult),
	}, nil
}

// BuildSelfReport constructs a valid agent-report/v1 report describing a real
// legatus render or validate run so Legatus outputs can feed into higher-level rollups.
func BuildSelfReport(mode string, data DashboardData, outputPath string, htmlBytes []byte) (Report, error) {
	status := StatusOK
	if data.Counts.Invalid > 0 || data.Counts.ConflictingDuplicates > 0 || data.Counts.Error > 0 ||
		data.Counts.InvalidEventChains > 0 || data.Counts.ExpiredActions > 0 ||
		data.Counts.ChangedActions > 0 || data.Counts.InvalidActionExpiries > 0 {
		status = StatusAttention
	}
	if data.Counts.Displayed == 0 && data.Counts.Invalid > 0 {
		status = StatusError
	}

	resultMap := map[string]any{
		"mode":              mode,
		"fleet_status":      data.FleetStatus,
		"dedupe_policy":     data.DedupePolicy,
		"total_inputs":      data.Counts.TotalInputs,
		"valid_reports":     data.Counts.Valid,
		"displayed_reports": data.Counts.Displayed,
		"unique_projects":   data.Counts.UniqueProjects,
		"duplicate_reports": data.Counts.Duplicates,
		"invalid_reports":   data.Counts.Invalid,
		"status_counts": map[string]int{
			string(StatusOK):        data.Counts.OK,
			string(StatusAttention): data.Counts.Attention,
			string(StatusError):     data.Counts.Error,
		},
		"projects": data.Projects,
	}
	// Summary tallies use *_counts keys so a self-report never collides with the
	// input schemas Legatus inspects on rollup (result.event_chain, result.events,
	// result.action_expiry, result.action_expiries, result.actions).
	if data.Counts.VerifiedEventChains > 0 || data.Counts.InvalidEventChains > 0 {
		resultMap["event_chain_counts"] = map[string]int{
			"verified": data.Counts.VerifiedEventChains,
			"invalid":  data.Counts.InvalidEventChains,
		}
	}
	if data.Counts.ActiveActions > 0 || data.Counts.ExpiredActions > 0 ||
		data.Counts.ChangedActions > 0 || data.Counts.InvalidActionExpiries > 0 {
		resultMap["action_expiry_counts"] = map[string]int{
			"active":  data.Counts.ActiveActions,
			"expired": data.Counts.ExpiredActions,
			"changed": data.Counts.ChangedActions,
			"invalid": data.Counts.InvalidActionExpiries,
		}
	}
	if outputPath != "" {
		resultMap["output_path"] = outputPath
	}
	if len(htmlBytes) > 0 {
		sum := sha256.Sum256(htmlBytes)
		resultMap["dashboard_bytes"] = len(htmlBytes)
		resultMap["dashboard_sha256"] = hex.EncodeToString(sum[:])
	}

	raw, err := json.Marshal(resultMap)
	if err != nil {
		return Report{}, err
	}

	summary := fmt.Sprintf(
		"Processed %d input(s) via %s: %d valid across %d project(s), %d duplicate(s), %d invalid.",
		data.Counts.TotalInputs,
		mode,
		data.Counts.Valid,
		data.Counts.UniqueProjects,
		data.Counts.Duplicates,
		data.Counts.Invalid,
	)

	return Report{
		Schema:  SchemaVersion,
		Project: ProjectName,
		Status:  status,
		Summary: summary,
		Result:  json.RawMessage(raw),
	}, nil
}
