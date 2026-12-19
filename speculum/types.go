package speculum

import (
	"errors"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	// AgentReportSchema is the Legatus-compatible agent report schema identifier.
	AgentReportSchema = "agent-report/v1"

	// ProjectName identifies speculum in agent-report/v1 outputs.
	ProjectName = "speculum"

	// KeyFileSchema identifies a private key file on disk.
	KeyFileSchema = "speculum/private-key/v1"

	// PublicKeyFileSchema identifies a pinned public key file on disk.
	PublicKeyFileSchema = "speculum/public-key/v1"

	// AttestationSchema identifies the signed attestation payload schema.
	AttestationSchema = "speculum/attestation/v1"

	// AttestationEnvelopeSchema identifies the signed attestation file envelope.
	AttestationEnvelopeSchema = "speculum/attestation-envelope/v1"

	// ComparisonReportSchema identifies a serialized reproduction comparison report.
	ComparisonReportSchema = "speculum/comparison-report/v1"

	// StreamIDPrefix prefixes Nexum SignedPacket StreamID values produced by speculum.
	StreamIDPrefix = "speculum/attestation/v1/"

	// MaxJSONFileBytes caps key and attestation JSON files read from disk.
	MaxJSONFileBytes = 1 << 20 // 1 MiB

	// MaxSourceRevisionBytes caps source revision identifiers.
	MaxSourceRevisionBytes = 256

	// MaxLabelBytes caps builder labels and artifact names.
	MaxLabelBytes = 256

	// MaxRecipeNoteBytes caps optional human-readable recipe notes.
	MaxRecipeNoteBytes = 2048
)

// ReportStatus represents the allowed agent-report/v1 status values.
type ReportStatus string

const (
	StatusOK        ReportStatus = "ok"
	StatusAttention ReportStatus = "attention"
	StatusError     ReportStatus = "error"
)

// Verdict classifies the outcome of an independent reproduction comparison.
type Verdict string

const (
	// VerdictReproduced means two distinct pinned builders independently attested
	// identical artifacts for the same source revision and build recipe (and
	// verified actual files are byte-for-byte identical when supplied).
	VerdictReproduced Verdict = "reproduced"

	// VerdictSignedMismatch means two distinct pinned builders produced
	// cryptographically valid attestations for the same source revision and build
	// recipe (and supplied files match their own attestations), but the produced
	// artifacts differ.
	VerdictSignedMismatch Verdict = "signed_mismatch"

	// VerdictUnverifiable means a valid reproduction comparison could not be
	// established due to missing data, bad keys, tamper, same signer, wrong
	// source/recipe, or local file mismatch.
	VerdictUnverifiable Verdict = "unverifiable"
)

// ReasonCode is a stable, machine-readable failure classification for
// unverifiable inputs and verification errors.
type ReasonCode string

const (
	ReasonMissingData            ReasonCode = "missing_data"
	ReasonInvalidInput           ReasonCode = "invalid_input"
	ReasonInvalidJSON            ReasonCode = "invalid_json"
	ReasonInvalidKey             ReasonCode = "invalid_key"
	ReasonSameSigner             ReasonCode = "same_signer"
	ReasonSignatureInvalid       ReasonCode = "signature_invalid"
	ReasonTamperedAttestation    ReasonCode = "tampered_attestation"
	ReasonInvalidAttestation     ReasonCode = "invalid_attestation"
	ReasonSourceRevisionMismatch ReasonCode = "source_revision_mismatch"
	ReasonRecipeDigestMismatch   ReasonCode = "recipe_digest_mismatch"
	ReasonExpectedSourceMismatch ReasonCode = "expected_source_mismatch"
	ReasonExpectedRecipeMismatch ReasonCode = "expected_recipe_mismatch"
	ReasonArtifactFileMissing    ReasonCode = "artifact_file_missing"
	ReasonArtifactFileMismatch   ReasonCode = "artifact_file_mismatch"
)

var (
	// ErrInvalidKey indicates a malformed or cryptographically invalid key.
	ErrInvalidKey = errors.New("speculum: invalid key")

	// ErrMissingData indicates a required field or file was empty or absent.
	ErrMissingData = errors.New("speculum: missing required data")

	// ErrInvalidInput indicates malformed input arguments or digest syntax.
	ErrInvalidInput = errors.New("speculum: invalid input")

	// ErrTamperedAttestation indicates envelope/payload tampering or digest mismatch.
	ErrTamperedAttestation = errors.New("speculum: tampered attestation")

	// ErrSignatureInvalid indicates Ed25519 signature or signer binding failure.
	ErrSignatureInvalid = errors.New("speculum: invalid signature")

	// ErrFileExists indicates an output file already exists and force was not set.
	ErrFileExists = errors.New("speculum: output file already exists")
)

// AgentReport is the Legatus-compatible agent-report/v1 envelope emitted by
// speculum CLI subcommands.
type AgentReport struct {
	Schema  string       `json:"schema"`
	Project string       `json:"project"`
	Status  ReportStatus `json:"status"`
	Summary string       `json:"summary"`
	Result  any          `json:"result"`
}

// PrivateKeyFile is the on-disk representation of a builder's Nexum v3
// signing identity (stored with 0600 permissions). Never share this file.
type PrivateKeyFile struct {
	Schema        string       `json:"schema"`
	Label         string       `json:"label,omitempty"`
	PublicID      string       `json:"public_id"`
	Ed25519SHA256 string       `json:"ed25519_sha256"`
	CreatedAtUTC  string       `json:"created_at_utc"`
	Identity      nex.Identity `json:"identity"`
	Public        nex.Public   `json:"public"`
}

// PublicKeyFile is the on-disk representation of a separately pinned builder
// public key distributed out-of-band to verifiers.
type PublicKeyFile struct {
	Schema        string     `json:"schema"`
	Label         string     `json:"label,omitempty"`
	PublicID      string     `json:"public_id"`
	Ed25519SHA256 string     `json:"ed25519_sha256"`
	CreatedAtUTC  string     `json:"created_at_utc"`
	Public        nex.Public `json:"public"`
}

// Attestation is the canonical payload signed inside a Nexum SignedPacket.
type Attestation struct {
	Schema            string `json:"schema"`
	ArtifactName      string `json:"artifact_name"`
	ArtifactSHA256    string `json:"artifact_sha256"`
	ArtifactSize      int64  `json:"artifact_size"`
	SourceRevision    string `json:"source_revision"`
	RecipeDigest      string `json:"recipe_digest"`
	RecipeNote        string `json:"recipe_note,omitempty"`
	BuilderLabel      string `json:"builder_label,omitempty"`
	SignerID          string `json:"signer_id"`
	SignerEd25519Hash string `json:"signer_ed25519_sha256"`
	CreatedAtUTC      string `json:"created_at_utc"`
}

// AttestationEnvelope pairs a human-inspectable Attestation with its
// cryptographically signed Nexum v3 SignedPacket proof. Verification
// checks Proof first and requires Payload to match the verified Proof bytes
// exactly.
type AttestationEnvelope struct {
	Schema  string           `json:"schema"`
	Payload Attestation      `json:"payload"`
	Proof   nex.SignedPacket `json:"proof"`
}

// Issue records a specific verification or input problem that renders a
// comparison unverifiable.
type Issue struct {
	Side   string     `json:"side,omitempty"`
	Code   ReasonCode `json:"code"`
	Detail string     `json:"detail"`
}

// AttestationSummary captures verified facts extracted from one side of a
// comparison.
type AttestationSummary struct {
	Verified          bool   `json:"verified"`
	SignerID          string `json:"signer_id,omitempty"`
	SignerEd25519Hash string `json:"signer_ed25519_sha256,omitempty"`
	BuilderLabel      string `json:"builder_label,omitempty"`
	ArtifactName      string `json:"artifact_name,omitempty"`
	ArtifactSHA256    string `json:"artifact_sha256,omitempty"`
	ArtifactSize      int64  `json:"artifact_size,omitempty"`
	SourceRevision    string `json:"source_revision,omitempty"`
	RecipeDigest      string `json:"recipe_digest,omitempty"`
	CreatedAtUTC      string `json:"created_at_utc,omitempty"`
	PacketHash        string `json:"packet_hash,omitempty"`
}

// FileCheck records the verification of an actual local artifact file against
// one or both signed attestations.
type FileCheck struct {
	Side            string `json:"side"`
	Path            string `json:"path"`
	ActualSHA256    string `json:"actual_sha256,omitempty"`
	ActualSize      int64  `json:"actual_size,omitempty"`
	MatchesAttested bool   `json:"matches_attested"`
	Detail          string `json:"detail,omitempty"`
}

// FileComparison records the direct streaming byte-for-byte comparison between
// two actual local artifact files.
type FileComparison struct {
	PathA           string `json:"path_a"`
	PathB           string `json:"path_b"`
	ByteEqual       bool   `json:"byte_equal"`
	SizeA           int64  `json:"size_a"`
	SizeB           int64  `json:"size_b"`
	SHA256A         string `json:"sha256_a"`
	SHA256B         string `json:"sha256_b"`
	FirstDiffOffset *int64 `json:"first_diff_offset,omitempty"`
}

// SignedMismatchDetail is populated ONLY when Verdict == VerdictSignedMismatch,
// separating genuine non-reproducibility from unverifiable inputs.
type SignedMismatchDetail struct {
	SourceRevision  string `json:"source_revision"`
	RecipeDigest    string `json:"recipe_digest"`
	ArtifactSHA256A string `json:"artifact_sha256_a"`
	ArtifactSizeA   int64  `json:"artifact_size_a"`
	ArtifactSHA256B string `json:"artifact_sha256_b"`
	ArtifactSizeB   int64  `json:"artifact_size_b"`
	SignerIDA       string `json:"signer_id_a"`
	SignerIDB       string `json:"signer_id_b"`
	FirstDiffOffset *int64 `json:"first_diff_offset,omitempty"`
}

// ComparisonReport is the complete result of comparing two independently signed
// build attestations (and optionally their actual local artifact files).
type ComparisonReport struct {
	Schema               string                `json:"schema"`
	Verdict              Verdict               `json:"verdict"`
	Status               ReportStatus          `json:"status"`
	Summary              string                `json:"summary"`
	DistinctSigners      bool                  `json:"distinct_signers"`
	SourceRevisionMatch  bool                  `json:"source_revision_match"`
	RecipeDigestMatch    bool                  `json:"recipe_digest_match"`
	ArtifactDigestMatch  bool                  `json:"artifact_digest_match"`
	FilesCompared        bool                  `json:"files_compared"`
	SourceRevision       string                `json:"source_revision,omitempty"`
	RecipeDigest         string                `json:"recipe_digest,omitempty"`
	ExpectedSource       string                `json:"expected_source_revision,omitempty"`
	ExpectedRecipeDigest string                `json:"expected_recipe_digest,omitempty"`
	AttestationA         AttestationSummary    `json:"attestation_a"`
	AttestationB         AttestationSummary    `json:"attestation_b"`
	FileChecks           []FileCheck           `json:"file_checks,omitempty"`
	FileComparison       *FileComparison       `json:"file_comparison,omitempty"`
	SignedMismatch       *SignedMismatchDetail `json:"signed_mismatch,omitempty"`
	Issues               []Issue               `json:"issues,omitempty"`
}

// ReportStatusForVerdict maps a comparison Verdict to an agent-report/v1 status.
func ReportStatusForVerdict(v Verdict) ReportStatus {
	switch v {
	case VerdictReproduced:
		return StatusOK
	case VerdictSignedMismatch:
		return StatusAttention
	default:
		return StatusError
	}
}
