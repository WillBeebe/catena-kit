package handoff

import (
	"errors"
	"fmt"
)

const (
	// AgentReportSchema is the Legatus-compatible agent-report/v1 schema ID.
	AgentReportSchema = "agent-report/v1"

	// ProjectName identifies Speculum in emitted agent-report/v1 envelopes.
	ProjectName = "speculum"

	// ReceiptSchema identifies the Speculum Nexum handoff receipt payload.
	ReceiptSchema = "speculum/nexum-handoff-receipt/v1"

	// ProvenanceScopeOffline explicitly marks receipts as offline verification
	// of exported Nexum proofs, making no claim of live Comlink/Nectere exchange.
	ProvenanceScopeOffline = "offline_exported_proof"

	// DefaultMaxHandoffBytes caps untrusted JSON handoff bundle size (4 MiB).
	DefaultMaxHandoffBytes int64 = 4 << 20

	// HardMaxHandoffBytes is the upper bound callers may configure for handoff JSON.
	HardMaxHandoffBytes int64 = 16 << 20

	// DefaultMaxArtifactBytes caps streamed local artifact hashing (64 MiB).
	DefaultMaxArtifactBytes int64 = 64 << 20

	// HardMaxArtifactBytes is the upper bound callers may configure for artifact hashing.
	HardMaxArtifactBytes int64 = 512 << 20

	// MaxSlotNameBytes caps the length of a chosen named artifact slot.
	MaxSlotNameBytes = 128
)

// ReportStatus represents the allowed agent-report/v1 status values.
type ReportStatus string

const (
	StatusOK        ReportStatus = "ok"
	StatusAttention ReportStatus = "attention"
	StatusError     ReportStatus = "error"
)

// ReasonCode classifies why verification failed.
type ReasonCode string

const (
	ReasonInvalidInput           ReasonCode = "invalid_input"
	ReasonInvalidPin             ReasonCode = "invalid_pin"
	ReasonInvalidSlot            ReasonCode = "invalid_slot"
	ReasonHandoffReadError       ReasonCode = "handoff_read_error"
	ReasonHandoffTooLarge        ReasonCode = "handoff_too_large"
	ReasonInvalidJSON            ReasonCode = "invalid_json"
	ReasonTrailingJSON           ReasonCode = "trailing_json"
	ReasonHandoffVerifyFailed    ReasonCode = "handoff_verification_failed"
	ReasonOutcomeNotAccepted     ReasonCode = "outcome_not_accepted"
	ReasonSlotNotFound           ReasonCode = "slot_not_found"
	ReasonDuplicateSlot          ReasonCode = "duplicate_slot"
	ReasonInvalidSlotDigest      ReasonCode = "invalid_slot_digest"
	ReasonArtifactReadError      ReasonCode = "artifact_read_error"
	ReasonArtifactTooLarge       ReasonCode = "artifact_too_large"
	ReasonArtifactDigestMismatch ReasonCode = "artifact_digest_mismatch"
)

var (
	// ErrInvalidInput indicates invalid options, paths, or limits.
	ErrInvalidInput = errors.New("handoff: invalid input")

	// ErrInvalidPin indicates a missing or malformed expected task ID or result hash pin.
	ErrInvalidPin = errors.New("handoff: invalid pin")

	// ErrHandoffTooLarge indicates the JSON handoff exceeded its size bound.
	ErrHandoffTooLarge = errors.New("handoff: handoff input exceeds maximum size")

	// ErrInvalidJSON indicates malformed JSON, wrong root type, or unknown fields.
	ErrInvalidJSON = errors.New("handoff: invalid JSON")

	// ErrTrailingJSON indicates unexpected trailing tokens or data after the root JSON object.
	ErrTrailingJSON = errors.New("handoff: trailing JSON data")

	// ErrHandoffVerification indicates nex.VerifyTaskHandoff rejected the bundle or pins.
	ErrHandoffVerification = errors.New("handoff: nexum handoff verification failed")

	// ErrOutcomeNotAccepted indicates the verified task outcome was not nex.TaskAccepted.
	ErrOutcomeNotAccepted = errors.New("handoff: task outcome is not accepted")

	// ErrSlotSelection indicates the chosen named slot was absent, duplicated, or invalid.
	ErrSlotSelection = errors.New("handoff: chosen artifact slot selection failed")

	// ErrArtifactTooLarge indicates the local artifact exceeded its size bound.
	ErrArtifactTooLarge = errors.New("handoff: artifact exceeds maximum size")

	// ErrArtifactDigestMismatch indicates the local artifact SHA-256 did not match the verified slot digest.
	ErrArtifactDigestMismatch = errors.New("handoff: local artifact SHA-256 mismatch")
)

// VerificationError pairs a stable ReasonCode with a sentinel category error
// and human-readable diagnostic detail.
type VerificationError struct {
	Code   ReasonCode
	Kind   error
	Detail string
	Cause  error
}

// Error implements the error interface.
func (e *VerificationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Detail)
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Cause)
	}
	return string(e.Code)
}

// Unwrap supports errors.Is and errors.As matching against both the sentinel
// Kind and any wrapped Cause error.
func (e *VerificationError) Unwrap() []error {
	if e == nil {
		return nil
	}
	var errs []error
	if e.Kind != nil {
		errs = append(errs, e.Kind)
	}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	return errs
}

// VerifyRequest holds the caller-supplied verification parameters and trust
// pins. ExpectedTaskID and ExpectedResultHash MUST come from an independently
// authenticated channel, never from the untrusted TaskHandoff bundle.
type VerifyRequest struct {
	HandoffPath        string
	ArtifactPath       string
	Slot               string
	ExpectedTaskID     string
	ExpectedResultHash string
	MaxHandoffBytes    int64
	MaxArtifactBytes   int64
}

// Receipt is the structured payload inside an agent-report/v1 report emitted
// by this verifier.
type Receipt struct {
	Schema              string     `json:"schema"`
	Verified            bool       `json:"verified"`
	ProvenanceScope     string     `json:"provenance_scope"`
	ReasonCode          ReasonCode `json:"reason_code,omitempty"`
	Error               string     `json:"error,omitempty"`
	ExpectedTaskID      string     `json:"expected_task_id,omitempty"`
	ExpectedResultHash  string     `json:"expected_result_hash,omitempty"`
	ChosenSlot          string     `json:"chosen_slot,omitempty"`
	GoalID              string     `json:"goal_id,omitempty"`
	TaskID              string     `json:"task_id,omitempty"`
	ProtocolID          string     `json:"protocol_id,omitempty"`
	WorkerID            string     `json:"worker_id,omitempty"`
	AuthorityID         string     `json:"authority_id,omitempty"`
	RequestID           string     `json:"request_id,omitempty"`
	Generation          uint64     `json:"generation,omitempty"`
	LeaseUntilHeight    uint64     `json:"lease_until_height,omitempty"`
	ProtocolHead        string     `json:"protocol_head,omitempty"`
	ResultHash          string     `json:"result_hash,omitempty"`
	Outcome             string     `json:"outcome,omitempty"`
	TaskPurpose         string     `json:"task_purpose,omitempty"`
	TaskScope           string     `json:"task_scope,omitempty"`
	SlotDigest          string     `json:"slot_digest,omitempty"`
	AvailableSlots      []string   `json:"available_slots,omitempty"`
	HandoffPath         string     `json:"handoff_path,omitempty"`
	HandoffSHA256       string     `json:"handoff_sha256,omitempty"`
	HandoffSizeBytes    *int64     `json:"handoff_size_bytes,omitempty"`
	ArtifactPath        string     `json:"artifact_path,omitempty"`
	ArtifactSHA256      string     `json:"artifact_sha256,omitempty"`
	ArtifactSizeBytes   *int64     `json:"artifact_size_bytes,omitempty"`
	ArtifactDigestMatch bool       `json:"artifact_digest_match"`
	Limitations         []string   `json:"limitations"`
}

// AgentReport is the canonical Legatus-compatible agent-report/v1 JSON envelope
// emitted with project="speculum".
type AgentReport struct {
	Schema  string       `json:"schema"`
	Project string       `json:"project"`
	Status  ReportStatus `json:"status"`
	Summary string       `json:"summary"`
	Result  Receipt      `json:"result"`
}

func defaultLimitations() []string {
	return []string{
		"Offline verification of an exported Nexum v3 TaskHandoff proof only; no live Comlink or Nectere exchange was performed.",
		"Expected task ID and result hash pins are trusted as supplied by the caller from an out-of-band authenticated channel.",
		"nex.VerifyTaskHandoff does not establish current lease ownership, coordinator wall-clock time, or transitive validity of upstream tasks.",
	}
}
