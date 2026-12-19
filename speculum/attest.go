package speculum

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

// AttestOptions configures creation of a signed build attestation.
type AttestOptions struct {
	Identity       nex.Identity
	ArtifactPath   string
	ArtifactName   string
	SourceRevision string
	RecipeDigest   string
	RecipeFile     string
	RecipeNote     string
	BuilderLabel   string
	Now            time.Time
}

// AttestFile hashes a local regular artifact file, validates metadata and
// recipe digest (or hashes RecipeFile), and returns a Nexum v3
// SignedPacket-backed AttestationEnvelope. No commands are executed.
func AttestFile(opts AttestOptions) (AttestationEnvelope, error) {
	pub, err := ValidatePrivateKey(opts.Identity)
	if err != nil {
		return AttestationEnvelope{}, err
	}
	if strings.TrimSpace(opts.ArtifactPath) == "" {
		return AttestationEnvelope{}, fmt.Errorf("%w: artifact path is required", ErrMissingData)
	}
	if err := validateTextField("source_revision", opts.SourceRevision, MaxSourceRevisionBytes); err != nil {
		return AttestationEnvelope{}, err
	}

	recipeDigest, err := resolveRecipeDigest(opts.RecipeDigest, opts.RecipeFile)
	if err != nil {
		return AttestationEnvelope{}, err
	}

	artifactName := opts.ArtifactName
	if artifactName == "" {
		artifactName = filepath.Base(opts.ArtifactPath)
	}
	if err := validateArtifactName(artifactName); err != nil {
		return AttestationEnvelope{}, err
	}

	if opts.RecipeNote != "" {
		if err := validateTextField("recipe_note", opts.RecipeNote, MaxRecipeNoteBytes); err != nil {
			return AttestationEnvelope{}, err
		}
	}
	if opts.BuilderLabel != "" {
		if err := validateTextField("builder_label", opts.BuilderLabel, MaxLabelBytes); err != nil {
			return AttestationEnvelope{}, err
		}
	}

	digest, err := HashFile(opts.ArtifactPath)
	if err != nil {
		return AttestationEnvelope{}, err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC().Format(time.RFC3339Nano)

	att := Attestation{
		Schema:            AttestationSchema,
		ArtifactName:      artifactName,
		ArtifactSHA256:    digest.SHA256,
		ArtifactSize:      digest.Size,
		SourceRevision:    opts.SourceRevision,
		RecipeDigest:      recipeDigest,
		RecipeNote:        opts.RecipeNote,
		BuilderLabel:      opts.BuilderLabel,
		SignerID:          pub.ID(),
		SignerEd25519Hash: Ed25519Fingerprint(pub.Signing),
		CreatedAtUTC:      nowUTC,
	}

	payloadBytes, err := json.Marshal(att)
	if err != nil {
		return AttestationEnvelope{}, err
	}

	streamID := StreamIDPrefix + digest.SHA256[:16]
	genesis, err := nex.PacketGenesisHash(streamID, nex.PacketKindArtifact, pub.ID())
	if err != nil {
		return AttestationEnvelope{}, fmt.Errorf("%w: compute genesis hash: %v", ErrInvalidInput, err)
	}

	pkt, err := nex.SignPacket(opts.Identity, nex.SignedPacket{
		Version:        nex.PacketVersionV1,
		StreamID:       streamID,
		Kind:           nex.PacketKindArtifact,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: genesis,
		PayloadBytes:   payloadBytes,
		AuthorID:       pub.ID(),
		CreatedAtUTC:   nowUTC,
	})
	if err != nil {
		return AttestationEnvelope{}, fmt.Errorf("%w: sign packet: %v", ErrSignatureInvalid, err)
	}

	return AttestationEnvelope{
		Schema:  AttestationEnvelopeSchema,
		Payload: att,
		Proof:   pkt,
	}, nil
}

// VerifyAttestation verifies env against a separately pinned Nexum v3
// public key. It verifies the Ed25519 SignedPacket proof first, validates all
// canonical payload fields, and requires env.Payload to equal the signed
// payload bytes exactly.
func VerifyAttestation(env *AttestationEnvelope, pinnedKey nex.Public) (Attestation, string, error) {
	if env == nil {
		return Attestation{}, "", fmt.Errorf("%w: attestation envelope is nil", ErrMissingData)
	}
	if err := ValidatePublicKey(pinnedKey); err != nil {
		return Attestation{}, "", err
	}
	if env.Schema == "" {
		return Attestation{}, "", fmt.Errorf("%w: attestation envelope schema is missing", ErrMissingData)
	}
	if env.Schema != AttestationEnvelopeSchema {
		return Attestation{}, "", fmt.Errorf("%w: unexpected attestation envelope schema %q", ErrTamperedAttestation, env.Schema)
	}
	if len(env.Proof.Signature) == 0 || len(env.Proof.PayloadBytes) == 0 {
		return Attestation{}, "", fmt.Errorf("%w: signed packet proof is incomplete", ErrMissingData)
	}
	if env.Proof.Kind != nex.PacketKindArtifact {
		return Attestation{}, "", fmt.Errorf("%w: unexpected packet kind %q", ErrTamperedAttestation, env.Proof.Kind)
	}
	if env.Proof.Seq != 0 || env.Proof.TotalPackets != 1 {
		return Attestation{}, "", fmt.Errorf("%w: expected single-packet stream (seq=0, total_packets=1), got seq=%d total=%d", ErrTamperedAttestation, env.Proof.Seq, env.Proof.TotalPackets)
	}
	if !strings.HasPrefix(env.Proof.StreamID, StreamIDPrefix) {
		return Attestation{}, "", fmt.Errorf("%w: unexpected stream_id prefix %q", ErrTamperedAttestation, env.Proof.StreamID)
	}

	if err := nex.VerifyPacket(pinnedKey, env.Proof); err != nil {
		switch {
		case errors.Is(err, nex.ErrPacketPayloadDigest):
			return Attestation{}, "", fmt.Errorf("%w: %v", ErrTamperedAttestation, err)
		case errors.Is(err, nex.ErrPacketSignature):
			return Attestation{}, "", fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
		default:
			return Attestation{}, "", fmt.Errorf("%w: %v", ErrTamperedAttestation, err)
		}
	}

	wantGenesis, err := nex.PacketGenesisHash(env.Proof.StreamID, nex.PacketKindArtifact, pinnedKey.ID())
	if err != nil {
		return Attestation{}, "", fmt.Errorf("%w: %v", ErrTamperedAttestation, err)
	}
	if subtle.ConstantTimeCompare([]byte(env.Proof.PrevPacketHash), []byte(wantGenesis)) != 1 {
		return Attestation{}, "", fmt.Errorf("%w: prev_packet_hash does not match speculum genesis hash", ErrTamperedAttestation)
	}

	var verified Attestation
	if err := decodeStrictJSON(env.Proof.PayloadBytes, &verified); err != nil {
		return Attestation{}, "", fmt.Errorf("%w: invalid signed payload JSON: %v", ErrTamperedAttestation, err)
	}

	if err := validateAttestationPayload(verified, pinnedKey, env.Proof.StreamID, env.Proof.CreatedAtUTC); err != nil {
		return Attestation{}, "", err
	}

	if env.Payload != verified {
		return Attestation{}, "", fmt.Errorf("%w: envelope payload does not match signed proof bytes", ErrTamperedAttestation)
	}

	pktHash, err := env.Proof.TryPacketHash()
	if err != nil {
		return Attestation{}, "", fmt.Errorf("%w: compute packet hash: %v", ErrTamperedAttestation, err)
	}
	return verified, pktHash, nil
}

// WriteAttestation writes env as formatted JSON to outPath, refusing to
// overwrite an existing file unless force is true.
func WriteAttestation(outPath string, env AttestationEnvelope, force bool) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("%w: attestation output path is required", ErrMissingData)
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileSafe(outPath, data, 0o644, force)
}

// LoadAttestation strictly decodes an AttestationEnvelope from a local JSON file.
func LoadAttestation(path string) (AttestationEnvelope, error) {
	if strings.TrimSpace(path) == "" {
		return AttestationEnvelope{}, fmt.Errorf("%w: attestation path is required", ErrMissingData)
	}
	var env AttestationEnvelope
	if err := readStrictJSONFile(path, &env); err != nil {
		return AttestationEnvelope{}, err
	}
	return env, nil
}

func resolveRecipeDigest(recipeDigest, recipeFile string) (string, error) {
	hasDigest := recipeDigest != ""
	hasFile := recipeFile != ""
	if hasDigest && hasFile {
		return "", fmt.Errorf("%w: specify either recipe_digest or recipe_file, not both", ErrInvalidInput)
	}
	if !hasDigest && !hasFile {
		return "", fmt.Errorf("%w: recipe_digest or recipe_file is required", ErrMissingData)
	}
	if hasDigest {
		if strings.TrimSpace(recipeDigest) == "" {
			return "", fmt.Errorf("recipe_digest: %w: must not be blank", ErrInvalidInput)
		}
		if err := ValidateSHA256(recipeDigest); err != nil {
			return "", fmt.Errorf("recipe_digest: %w", err)
		}
		return recipeDigest, nil
	}
	if strings.TrimSpace(recipeFile) == "" {
		return "", fmt.Errorf("recipe_file: %w: must not be blank", ErrInvalidInput)
	}
	fd, err := HashFile(recipeFile)
	if err != nil {
		return "", fmt.Errorf("recipe_file: %w", err)
	}
	return fd.SHA256, nil
}

func validateArtifactName(name string) error {
	if err := validateTextField("artifact_name", name, MaxLabelBytes); err != nil {
		return err
	}
	if name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("%w: artifact_name must be a clean filename without path separators", ErrInvalidInput)
	}
	return nil
}

func validateAttestationPayload(a Attestation, pinnedKey nex.Public, streamID, proofCreatedAt string) error {
	if a.Schema == "" {
		return fmt.Errorf("%w: payload schema is missing", ErrMissingData)
	}
	if a.Schema != AttestationSchema {
		return fmt.Errorf("%w: unexpected payload schema %q", ErrTamperedAttestation, a.Schema)
	}
	if err := validateArtifactName(a.ArtifactName); err != nil {
		return err
	}
	if err := ValidateSHA256(a.ArtifactSHA256); err != nil {
		return fmt.Errorf("artifact_sha256: %w", err)
	}
	if a.ArtifactSize < 0 {
		return fmt.Errorf("%w: artifact_size must be >= 0", ErrInvalidInput)
	}
	if (a.ArtifactSize == 0) != (a.ArtifactSHA256 == emptyFileSHA256) {
		return fmt.Errorf("%w: artifact_size %d is inconsistent with artifact_sha256", ErrTamperedAttestation, a.ArtifactSize)
	}
	if err := validateTextField("source_revision", a.SourceRevision, MaxSourceRevisionBytes); err != nil {
		return err
	}
	if err := ValidateSHA256(a.RecipeDigest); err != nil {
		return fmt.Errorf("recipe_digest: %w", err)
	}
	if a.RecipeNote != "" {
		if err := validateTextField("recipe_note", a.RecipeNote, MaxRecipeNoteBytes); err != nil {
			return err
		}
	}
	if a.BuilderLabel != "" {
		if err := validateTextField("builder_label", a.BuilderLabel, MaxLabelBytes); err != nil {
			return err
		}
	}
	if a.SignerID != pinnedKey.ID() {
		return fmt.Errorf("%w: payload signer_id does not match pinned key ID", ErrSignatureInvalid)
	}
	if a.SignerEd25519Hash != Ed25519Fingerprint(pinnedKey.Signing) {
		return fmt.Errorf("%w: payload signer_ed25519_sha256 does not match pinned Ed25519 key", ErrSignatureInvalid)
	}
	if a.CreatedAtUTC != proofCreatedAt {
		return fmt.Errorf("%w: payload created_at_utc does not match signed packet timestamp", ErrTamperedAttestation)
	}
	wantStreamID := StreamIDPrefix + a.ArtifactSHA256[:16]
	if streamID != wantStreamID {
		return fmt.Errorf("%w: signed packet stream_id does not match artifact_sha256 prefix", ErrTamperedAttestation)
	}
	return nil
}
