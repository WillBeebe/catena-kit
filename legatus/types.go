package legatus

import (
	"encoding/json"
	"fmt"
	"time"
)

const (
	// SchemaVersion is the required schema identifier for ecosystem reports.
	SchemaVersion = "agent-report/v1"

	// ProjectName is Legatus's own project identifier for self-reports.
	ProjectName = "legatus"

	// GeneratorID identifies this tool in dashboard provenance metadata.
	GeneratorID = "github.com/WillBeebe/catena-kit/legatus"

	// DefaultTitle is the default dashboard heading when no custom title is supplied.
	DefaultTitle = "Legatus — Local Operator Console"

	// DefaultMaxInputBytes caps single report file ingestion to guard against
	// accidental memory exhaustion on untrusted inputs (10 MiB).
	DefaultMaxInputBytes int64 = 10 << 20

	// DefaultMaxJSONDepth caps nested JSON objects/arrays during strict parsing
	// to prevent pathological indentation and stack/memory amplification.
	DefaultMaxJSONDepth = 32

	// DefaultMaxPrettyBytes caps indented JSON evidence output per report before
	// falling back to compact JSON.
	DefaultMaxPrettyBytes = 16 << 10

	// DefaultMaxFieldPrettyBytes caps indented JSON output for an individual
	// complex top-level evidence field before falling back to compact JSON.
	DefaultMaxFieldPrettyBytes = 4 << 10

	// maxSnippetBytes caps raw excerpts stored for invalid input diagnostics.
	maxSnippetBytes = 512

	// maxSearchIndexRunes caps per-card client-side search index attribute length.
	maxSearchIndexRunes = 4096

	// maxPreviewFields caps top-level summary chips shown on collapsed report cards.
	maxPreviewFields = 6
)

// Status represents the allowed health states of an agent-report/v1 report.
type Status string

const (
	StatusOK        Status = "ok"
	StatusAttention Status = "attention"
	StatusError     Status = "error"
)

// Valid reports whether s is one of the allowed agent-report/v1 status values.
func (s Status) Valid() bool {
	switch s {
	case StatusOK, StatusAttention, StatusError:
		return true
	default:
		return false
	}
}

// Label returns a concise uppercase display label for the status.
func (s Status) Label() string {
	switch s {
	case StatusOK:
		return "OK"
	case StatusAttention:
		return "ATTENTION"
	case StatusError:
		return "ERROR"
	default:
		return "UNKNOWN"
	}
}

// Symbol returns a non-color visual indicator paired with the status label.
func (s Status) Symbol() string {
	switch s {
	case StatusOK:
		return "✓"
	case StatusAttention:
		return "!"
	case StatusError:
		return "✕"
	default:
		return "?"
	}
}

// DedupePolicy controls how duplicate project reports are handled during ingestion.
type DedupePolicy string

const (
	// DedupeKeep retains all valid reports and annotates duplicates explicitly.
	DedupeKeep DedupePolicy = "keep"
	// DedupeFirst retains only the first valid report per project and records
	// subsequent duplicates in SkippedDuplicates.
	DedupeFirst DedupePolicy = "first"
	// DedupeLast retains only the last valid report per project and records
	// earlier duplicates in SkippedDuplicates.
	DedupeLast DedupePolicy = "last"
)

// ParseDedupePolicy validates and parses a dedupe policy flag value.
func ParseDedupePolicy(raw string) (DedupePolicy, error) {
	switch DedupePolicy(raw) {
	case "", DedupeKeep:
		return DedupeKeep, nil
	case DedupeFirst:
		return DedupeFirst, nil
	case DedupeLast:
		return DedupeLast, nil
	default:
		return "", fmt.Errorf("invalid dedupe policy %q (allowed: keep, first, last)", raw)
	}
}

// DuplicateKind classifies how a valid report duplicates another report.
type DuplicateKind string

const (
	DuplicateNone     DuplicateKind = ""
	DuplicateExact    DuplicateKind = "exact"
	DuplicateConflict DuplicateKind = "conflict"
)

// Report is the canonical agent-report/v1 wire structure shared across the ecosystem.
type Report struct {
	Schema  string          `json:"schema"`
	Project string          `json:"project"`
	Status  Status          `json:"status"`
	Summary string          `json:"summary"`
	Result  json.RawMessage `json:"result"`
}

// Input represents a single raw report source to ingest.
type Input struct {
	Source string
	Data   []byte
	Err    error // Optional pre-existing read error (e.g., unreadable path)
}

// Options configures report ingestion and dashboard generation.
type Options struct {
	Title          string
	Dedupe         DedupePolicy
	MaxInputBytes  int64
	MaxJSONDepth   int
	MaxPrettyBytes int
	SkipFormatting bool
	Now            func() time.Time
}

func (o Options) normalized() Options {
	out := o
	if out.Title == "" {
		out.Title = DefaultTitle
	}
	if out.Dedupe == "" {
		out.Dedupe = DedupeKeep
	}
	if out.MaxInputBytes <= 0 {
		out.MaxInputBytes = DefaultMaxInputBytes
	}
	if out.MaxJSONDepth <= 0 {
		out.MaxJSONDepth = DefaultMaxJSONDepth
	}
	if out.MaxPrettyBytes <= 0 {
		out.MaxPrettyBytes = DefaultMaxPrettyBytes
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	return out
}

// Provenance records immutable origin and integrity metadata for an ingested input.
type Provenance struct {
	Source          string `json:"source"`
	InputIndex      int    `json:"input_index"`
	RawSHA256       string `json:"raw_sha256,omitempty"`
	CanonicalSHA256 string `json:"canonical_sha256,omitempty"`
	SizeBytes       int64  `json:"size_bytes"`
	IngestedAt      string `json:"ingested_at"`
}

// ShortRawSHA returns the first 12 hex characters of the raw file digest.
func (p Provenance) ShortRawSHA() string {
	if len(p.RawSHA256) <= 12 {
		return p.RawSHA256
	}
	return p.RawSHA256[:12]
}

// ShortCanonicalSHA returns the first 12 hex characters of the canonical payload digest.
func (p Provenance) ShortCanonicalSHA() string {
	if len(p.CanonicalSHA256) <= 12 {
		return p.CanonicalSHA256
	}
	return p.CanonicalSHA256[:12]
}

// EvidenceField is a single deterministic top-level entry extracted from report.result.
type EvidenceField struct {
	Key        string `json:"key"`
	Value      string `json:"value"`
	IsComplex  bool   `json:"is_complex"`
	SummaryVal string `json:"summary_val"`
}

// IngestedReport combines a validated Report with provenance, duplicate metadata,
// optional signed nexum/event/v1 chain and action-expiry metadata, and structured
// evidence prepared for safe rendering.
type IngestedReport struct {
	Report            Report               `json:"report"`
	Provenance        Provenance           `json:"provenance"`
	NormalizedProject string               `json:"normalized_project"`
	DuplicateKind     DuplicateKind        `json:"duplicate_kind,omitempty"`
	DuplicateOfIndex  int                  `json:"duplicate_of_index,omitempty"`
	DuplicateOfSource string               `json:"duplicate_of_source,omitempty"`
	HasLaterDuplicate bool                 `json:"has_later_duplicate,omitempty"`
	EventChain        *EventChainSummary   `json:"event_chain,omitempty"`
	ActionExpiry      *ActionExpirySummary `json:"action_expiry,omitempty"`
	EvidenceFields    []EvidenceField      `json:"evidence_fields,omitempty"`
	PreviewFields     []EvidenceField      `json:"preview_fields,omitempty"`
	ResultPrettyJSON  string               `json:"result_pretty_json"`
	ResultKeyCount    int                  `json:"result_key_count"`
	ExtraTopKeys      []string             `json:"extra_top_keys,omitempty"`
	SearchIndex       string               `json:"-"`
}

// IsDuplicate reports whether this report duplicates an earlier input.
func (r IngestedReport) IsDuplicate() bool {
	return r.DuplicateKind != DuplicateNone
}

// DuplicateFilterTag returns the normalized filter attribute for client-side filtering.
func (r IngestedReport) DuplicateFilterTag() string {
	if r.DuplicateKind != DuplicateNone || r.HasLaterDuplicate {
		return "duplicate"
	}
	return "unique"
}

// DuplicateBadge returns a concise human label for duplicate annotations.
func (r IngestedReport) DuplicateBadge() string {
	switch r.DuplicateKind {
	case DuplicateExact:
		return fmt.Sprintf("Exact duplicate of #%d", r.DuplicateOfIndex)
	case DuplicateConflict:
		return fmt.Sprintf("Project collision with #%d", r.DuplicateOfIndex)
	default:
		if r.HasLaterDuplicate {
			return "Multiple reports for project"
		}
		return ""
	}
}

// EventChainBadge returns a concise display label for an embedded event chain.
func (r IngestedReport) EventChainBadge() string {
	if r.EventChain == nil {
		return ""
	}
	switch r.EventChain.Status {
	case EventChainVerified:
		if r.EventChain.EventCount == 1 {
			return "Event chain verified (1)"
		}
		return fmt.Sprintf("Event chain verified (%d)", r.EventChain.EventCount)
	case EventChainEmpty:
		return "Event chain empty"
	default:
		return "Event chain invalid"
	}
}

// EventChainBadgeClass returns a CSS badge modifier for the embedded event chain.
func (r IngestedReport) EventChainBadgeClass() string {
	if r.EventChain == nil {
		return ""
	}
	switch r.EventChain.Status {
	case EventChainVerified:
		return "badge-verified"
	case EventChainEmpty:
		return "badge-neutral"
	default:
		return "badge-invalid"
	}
}

// ActionExpiryBadge returns a concise display label for embedded action-expiry metadata.
func (r IngestedReport) ActionExpiryBadge() string {
	if r.ActionExpiry == nil || r.ActionExpiry.Total == 0 {
		return ""
	}
	switch {
	case r.ActionExpiry.Changed > 0:
		return fmt.Sprintf("Action changed (%d)", r.ActionExpiry.Changed)
	case r.ActionExpiry.Invalid > 0:
		return fmt.Sprintf("Action expiry invalid (%d)", r.ActionExpiry.Invalid)
	case r.ActionExpiry.Expired > 0:
		if r.ActionExpiry.Expired == 1 {
			return "1 action expired"
		}
		return fmt.Sprintf("%d actions expired", r.ActionExpiry.Expired)
	default:
		if r.ActionExpiry.Active == 1 {
			return "1 active action"
		}
		return fmt.Sprintf("%d active actions", r.ActionExpiry.Active)
	}
}

// ActionExpiryBadgeClass returns a CSS badge modifier for embedded action-expiry metadata.
func (r IngestedReport) ActionExpiryBadgeClass() string {
	if r.ActionExpiry == nil || r.ActionExpiry.Total == 0 {
		return ""
	}
	switch {
	case r.ActionExpiry.Changed > 0 || r.ActionExpiry.Invalid > 0:
		return "badge-invalid"
	case r.ActionExpiry.Expired > 0:
		return "badge-expired"
	default:
		return "badge-verified"
	}
}

// InvalidCode classifies why an input failed validation or ingestion.
type InvalidCode string

const (
	InvalidCodeReadError     InvalidCode = "read_error"
	InvalidCodeUnsafeFile    InvalidCode = "unsafe_file"
	InvalidCodeTooLarge      InvalidCode = "too_large"
	InvalidCodeTooDeep       InvalidCode = "max_depth_exceeded"
	InvalidCodeInvalidUTF8   InvalidCode = "invalid_utf8"
	InvalidCodeDuplicateKey  InvalidCode = "duplicate_key"
	InvalidCodeEmpty         InvalidCode = "empty_input"
	InvalidCodeInvalidJSON   InvalidCode = "invalid_json"
	InvalidCodeTrailingData  InvalidCode = "trailing_data"
	InvalidCodeInvalidType   InvalidCode = "invalid_type"
	InvalidCodeInvalidSchema InvalidCode = "invalid_schema"
	InvalidCodeInvalidStatus InvalidCode = "invalid_status"
	InvalidCodeMissingField  InvalidCode = "missing_field"
	InvalidCodeInvalidResult InvalidCode = "invalid_result"
)

// InvalidReport captures structured diagnostics for an input that failed ingestion.
type InvalidReport struct {
	Provenance Provenance  `json:"provenance"`
	Code       InvalidCode `json:"code"`
	Message    string      `json:"message"`
	RawSnippet string      `json:"raw_snippet,omitempty"`
}

// SkippedDuplicate records a valid report omitted from the active card list due
// to a non-keep deduplication policy (first or last).
type SkippedDuplicate struct {
	Project         string        `json:"project"`
	Status          Status        `json:"status"`
	Provenance      Provenance    `json:"provenance"`
	DuplicateKind   DuplicateKind `json:"duplicate_kind"`
	RetainedIndex   int           `json:"retained_index"`
	RetainedSource  string        `json:"retained_source"`
	DedupePolicyHit DedupePolicy  `json:"dedupe_policy"`
}

// Counts aggregates health, duplicate, invalid-input, event-chain, and
// action-expiry tallies across a dashboard.
type Counts struct {
	TotalInputs           int `json:"total_inputs"`
	Valid                 int `json:"valid"`
	Displayed             int `json:"displayed"`
	OK                    int `json:"ok"`
	Attention             int `json:"attention"`
	Error                 int `json:"error"`
	UniqueProjects        int `json:"unique_projects"`
	Duplicates            int `json:"duplicates"`
	ExactDuplicates       int `json:"exact_duplicates"`
	ConflictingDuplicates int `json:"conflicting_duplicates"`
	SkippedDuplicates     int `json:"skipped_duplicates"`
	Invalid               int `json:"invalid"`
	VerifiedEventChains   int `json:"verified_event_chains,omitempty"`
	InvalidEventChains    int `json:"invalid_event_chains,omitempty"`
	ActiveActions         int `json:"active_actions,omitempty"`
	ExpiredActions        int `json:"expired_actions,omitempty"`
	ChangedActions        int `json:"changed_actions,omitempty"`
	InvalidActionExpiries int `json:"invalid_action_expiries,omitempty"`
}

// FleetStatus summarizes overall dashboard status: "ok", "attention", "error", or "empty".
type FleetStatus string

const (
	FleetEmpty     FleetStatus = "empty"
	FleetOK        FleetStatus = "ok"
	FleetAttention FleetStatus = "attention"
	FleetError     FleetStatus = "error"
)

// Label returns a human-readable fleet health badge label.
func (f FleetStatus) Label() string {
	switch f {
	case FleetOK:
		return "ALL SYSTEMS OK"
	case FleetAttention:
		return "ATTENTION NEEDED"
	case FleetError:
		return "ERRORS DETECTED"
	default:
		return "NO VALID REPORTS"
	}
}

// DashboardData is the complete immutable model rendered into the standalone HTML dashboard.
type DashboardData struct {
	Title             string             `json:"title"`
	Generator         string             `json:"generator"`
	Schema            string             `json:"schema"`
	GeneratedAt       string             `json:"generated_at"`
	DedupePolicy      DedupePolicy       `json:"dedupe_policy"`
	FleetStatus       FleetStatus        `json:"fleet_status"`
	Counts            Counts             `json:"counts"`
	Reports           []IngestedReport   `json:"reports"`
	SkippedDuplicates []SkippedDuplicate `json:"skipped_duplicates,omitempty"`
	Invalid           []InvalidReport    `json:"invalid,omitempty"`
	Projects          []string           `json:"projects,omitempty"`
	CSP               string             `json:"-"`
}
