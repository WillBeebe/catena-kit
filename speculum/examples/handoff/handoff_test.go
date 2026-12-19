package handoff

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

func TestVerifyFiles_AcceptedSuccessAndAgentReportV1Contract(t *testing.T) {
	dir := t.TempDir()
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}

	handoffPath := filepath.Join(dir, "handoff.json")
	artifactPath := filepath.Join(dir, "release-artifact.json")
	if err := os.WriteFile(handoffPath, bundle.HandoffJSON, 0o600); err != nil {
		t.Fatalf("write handoff: %v", err)
	}
	if err := os.WriteFile(artifactPath, bundle.ArtifactBytes, 0o600); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	report, err := VerifyFiles(VerifyRequest{
		HandoffPath:        handoffPath,
		ArtifactPath:       artifactPath,
		Slot:               bundle.Slot,
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
	if err != nil {
		t.Fatalf("VerifyFiles failed: %v", err)
	}

	assertValidAgentReportV1(t, report, StatusOK)

	r := report.Result
	if !r.Verified || !r.ArtifactDigestMatch {
		t.Fatalf("expected verified=true and artifact_digest_match=true, got %+v", r)
	}
	if r.ProvenanceScope != ProvenanceScopeOffline {
		t.Errorf("provenance_scope=%q, want %q", r.ProvenanceScope, ProvenanceScopeOffline)
	}
	if r.TaskID != bundle.ExpectedTaskID {
		t.Errorf("task_id=%q, want %q", r.TaskID, bundle.ExpectedTaskID)
	}
	if r.ResultHash != bundle.ExpectedResultHash {
		t.Errorf("result_hash=%q, want %q", r.ResultHash, bundle.ExpectedResultHash)
	}
	if r.Outcome != string(nex.TaskAccepted) {
		t.Errorf("outcome=%q, want %q", r.Outcome, nex.TaskAccepted)
	}
	if r.ChosenSlot != bundle.Slot {
		t.Errorf("chosen_slot=%q, want %q", r.ChosenSlot, bundle.Slot)
	}
	if r.SlotDigest != bundle.ArtifactSHA256 || r.ArtifactSHA256 != bundle.ArtifactSHA256 {
		t.Errorf("digest mismatch: slot=%q actual=%q want=%q", r.SlotDigest, r.ArtifactSHA256, bundle.ArtifactSHA256)
	}
	if r.ArtifactSizeBytes == nil || *r.ArtifactSizeBytes != int64(len(bundle.ArtifactBytes)) {
		t.Errorf("artifact_size_bytes=%v, want %d", r.ArtifactSizeBytes, len(bundle.ArtifactBytes))
	}
	if r.HandoffSizeBytes == nil || *r.HandoffSizeBytes != int64(len(bundle.HandoffJSON)) {
		t.Errorf("handoff_size_bytes=%v, want %d", r.HandoffSizeBytes, len(bundle.HandoffJSON))
	}
	if r.GoalID == "" || r.ProtocolID == "" || r.WorkerID == "" || r.AuthorityID == "" || r.ProtocolHead == "" {
		t.Errorf("missing verified identity/protocol fields: %+v", r)
	}
	if len(r.Limitations) == 0 {
		t.Errorf("expected explicit offline limitations in receipt")
	}
}

func TestVerifyFiles_MultiSlotSelectsChosenNamedSlot(t *testing.T) {
	dir := t.TempDir()
	sbomContent := []byte(`{"spdxVersion":"SPDX-2.3","name":"speculum-demo"}` + "\n")
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{
		PrimarySlot: "release-binary",
		ExtraArtifacts: []SampleArtifact{
			{Slot: "sbom", Content: sbomContent, MediaType: "application/spdx+json"},
		},
	})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}

	// Verify primary chosen slot.
	rep1, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
		Slot:               "release-binary",
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
	if err != nil {
		t.Fatalf("verify primary slot failed: %v", err)
	}
	if !rep1.Result.Verified || rep1.Result.ChosenSlot != "release-binary" || len(rep1.Result.AvailableSlots) != 2 {
		t.Fatalf("unexpected primary slot receipt: %+v", rep1.Result)
	}

	// Verify secondary chosen slot against its own artifact bytes.
	rep2, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(sbomContent), VerifyRequest{
		Slot:               "sbom",
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
	if err != nil {
		t.Fatalf("verify secondary slot failed: %v", err)
	}
	if !rep2.Result.Verified || rep2.Result.ChosenSlot != "sbom" {
		t.Fatalf("unexpected secondary slot receipt: %+v", rep2.Result)
	}

	// Cross-wire: verify "sbom" slot against primary artifact bytes -> must fail.
	repCross, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
		Slot:               "sbom",
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
	assertFailure(t, repCross, err, ErrArtifactDigestMismatch, ReasonArtifactDigestMismatch)

	// Missing slot name -> must fail.
	repMissing, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
		Slot:               "unknown-slot",
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
	assertFailure(t, repMissing, err, ErrSlotSelection, ReasonSlotNotFound)
}

func TestVerify_WrongPinsAndMalformedPinsRejected(t *testing.T) {
	dir := t.TempDir()
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}

	t.Run("wrong expected task ID pin", func(t *testing.T) {
		rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     flipHex(bundle.ExpectedTaskID),
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrHandoffVerification, ReasonHandoffVerifyFailed)
	})

	t.Run("wrong expected result hash pin", func(t *testing.T) {
		rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: flipHex(bundle.ExpectedResultHash),
		})
		assertFailure(t, rep, err, ErrHandoffVerification, ReasonHandoffVerifyFailed)
	})

	t.Run("missing or malformed pins", func(t *testing.T) {
		badPins := []string{
			"",
			"not-a-hash",
			strings.ToUpper(bundle.ExpectedTaskID),
			bundle.ExpectedTaskID + "00",
			" " + bundle.ExpectedTaskID,
		}
		for _, bad := range badPins {
			rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
				Slot:               bundle.Slot,
				ExpectedTaskID:     bad,
				ExpectedResultHash: bundle.ExpectedResultHash,
			})
			assertFailure(t, rep, err, ErrInvalidPin, ReasonInvalidPin)

			rep2, err2 := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
				Slot:               bundle.Slot,
				ExpectedTaskID:     bundle.ExpectedTaskID,
				ExpectedResultHash: bad,
			})
			assertFailure(t, rep2, err2, ErrInvalidPin, ReasonInvalidPin)
		}
	})

	t.Run("spoofed pin fields injected into untrusted bundle rejected", func(t *testing.T) {
		var raw map[string]any
		if err := json.Unmarshal(bundle.HandoffJSON, &raw); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		raw["expected_task_id"] = bundle.ExpectedTaskID
		raw["expected_result_hash"] = bundle.ExpectedResultHash
		injected, err := json.Marshal(raw)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rep, err := VerifyBytes(injected, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrInvalidJSON, ReasonInvalidJSON)
	})
}

func TestVerify_MutatedAndInvalidArtifactsRejected(t *testing.T) {
	dir := t.TempDir()
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}

	handoffPath := filepath.Join(dir, "handoff.json")
	if err := os.WriteFile(handoffPath, bundle.HandoffJSON, 0o600); err != nil {
		t.Fatalf("write handoff: %v", err)
	}

	t.Run("single byte mutated artifact", func(t *testing.T) {
		mutated := append([]byte(nil), bundle.ArtifactBytes...)
		mutated[0] ^= 0x01
		artPath := filepath.Join(dir, "mutated.json")
		if err := os.WriteFile(artPath, mutated, 0o600); err != nil {
			t.Fatalf("write mutated artifact: %v", err)
		}
		rep, err := VerifyFiles(VerifyRequest{
			HandoffPath:        handoffPath,
			ArtifactPath:       artPath,
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrArtifactDigestMismatch, ReasonArtifactDigestMismatch)
		if rep.Result.ArtifactDigestMatch {
			t.Errorf("expected artifact_digest_match=false")
		}
		if rep.Result.ArtifactSHA256 == "" || rep.Result.ArtifactSHA256 == bundle.ArtifactSHA256 {
			t.Errorf("expected actual mutated SHA-256 recorded in receipt, got %q", rep.Result.ArtifactSHA256)
		}
	})

	t.Run("empty truncated artifact", func(t *testing.T) {
		rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(nil), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrArtifactDigestMismatch, ReasonArtifactDigestMismatch)
	})

	t.Run("missing artifact file", func(t *testing.T) {
		rep, err := VerifyFiles(VerifyRequest{
			HandoffPath:        handoffPath,
			ArtifactPath:       filepath.Join(dir, "does-not-exist.bin"),
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrInvalidInput, ReasonArtifactReadError)
	})

	t.Run("directory passed as artifact path", func(t *testing.T) {
		rep, err := VerifyFiles(VerifyRequest{
			HandoffPath:        handoffPath,
			ArtifactPath:       dir,
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrInvalidInput, ReasonArtifactReadError)
	})
}

func TestVerify_NonAcceptedOutcomesRejected(t *testing.T) {
	for _, outcome := range []nex.TaskOutcome{nex.TaskIncomplete, nex.TaskRejected} {
		t.Run(string(outcome), func(t *testing.T) {
			dir := t.TempDir()
			bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{
				Outcome: outcome,
			})
			if err != nil {
				t.Fatalf("BuildLocalHandoff(%s): %v", outcome, err)
			}
			// Confirm the Nexum bundle itself is cryptographically valid, so our
			// verifier is genuinely enforcing the accepted-outcome policy.
			if _, err := nex.VerifyTaskHandoff(bundle.Handoff, bundle.ExpectedTaskID, bundle.ExpectedResultHash); err != nil {
				t.Fatalf("expected valid Nexum handoff for %s, got %v", outcome, err)
			}

			rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
				Slot:               bundle.Slot,
				ExpectedTaskID:     bundle.ExpectedTaskID,
				ExpectedResultHash: bundle.ExpectedResultHash,
			})
			assertFailure(t, rep, err, ErrOutcomeNotAccepted, ReasonOutcomeNotAccepted)
			if rep.Result.Outcome != string(outcome) {
				t.Errorf("recorded outcome=%q, want %q", rep.Result.Outcome, outcome)
			}
		})
	}
}

func TestVerify_TamperedHandoffRejected(t *testing.T) {
	dir := t.TempDir()
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}

	t.Run("corrupted claim signature", func(t *testing.T) {
		h := cloneHandoff(t, bundle.Handoff)
		h.ClaimSignature[0] ^= 0xff
		wire := mustMarshal(t, h)
		rep, err := VerifyBytes(wire, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrHandoffVerification, ReasonHandoffVerifyFailed)
	})

	t.Run("tampered task purpose", func(t *testing.T) {
		h := cloneHandoff(t, bundle.Handoff)
		h.Task.Purpose = "tampered purpose"
		wire := mustMarshal(t, h)
		rep, err := VerifyBytes(wire, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrHandoffVerification, ReasonHandoffVerifyFailed)
	})

	t.Run("forged outcome even with repinned result hash", func(t *testing.T) {
		incBundle, err := BuildLocalHandoff(filepath.Join(t.TempDir(), "store"), DemoConfig{
			Outcome: nex.TaskIncomplete,
		})
		if err != nil {
			t.Fatalf("BuildLocalHandoff(incomplete): %v", err)
		}
		h := cloneHandoff(t, incBundle.Handoff)
		h.Result.Outcome = nex.TaskAccepted
		forgedResultPin := nex.Hash(h.Result)
		wire := mustMarshal(t, h)
		rep, err := VerifyBytes(wire, bytes.NewReader(incBundle.ArtifactBytes), VerifyRequest{
			Slot:               incBundle.Slot,
			ExpectedTaskID:     incBundle.ExpectedTaskID,
			ExpectedResultHash: forgedResultPin,
		})
		assertFailure(t, rep, err, ErrHandoffVerification, ReasonHandoffVerifyFailed)
	})
}

func TestVerify_StrictJSONAndTrailingDataRejected(t *testing.T) {
	dir := t.TempDir()
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}

	req := VerifyRequest{
		Slot:               bundle.Slot,
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	}

	trailingCases := []struct {
		name string
		data []byte
	}{
		{name: "trailing JSON object", data: append(append([]byte(nil), bundle.HandoffJSON...), []byte(`{"extra":true}`)...)},
		{name: "trailing JSON primitive", data: append(append([]byte(nil), bundle.HandoffJSON...), []byte(` 42`)...)},
		{name: "trailing garbage bytes", data: append(append([]byte(nil), bundle.HandoffJSON...), []byte(` not-json`)...)},
	}
	for _, tc := range trailingCases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := VerifyBytes(tc.data, bytes.NewReader(bundle.ArtifactBytes), req)
			assertFailure(t, rep, err, ErrTrailingJSON, ReasonTrailingJSON)
		})
	}

	invalidJSONCases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "whitespace", data: []byte("   \n\t ")},
		{name: "null", data: []byte("null")},
		{name: "array", data: []byte("[]")},
		{name: "string", data: []byte(`"hello"`)},
		{name: "truncated object", data: []byte(`{"Task":`)},
		{name: "invalid UTF-8", data: []byte("{\"Task\":\"\xff\"}")},
		{name: "duplicate case-variant key", data: []byte(`{"Task":{},"task":{}}`)},
		{name: "excessive nesting depth", data: []byte(strings.Repeat(`{"a":`, maxJSONNestingDepth+2) + `1` + strings.Repeat(`}`, maxJSONNestingDepth+2))},
	}
	for _, tc := range invalidJSONCases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := VerifyBytes(tc.data, bytes.NewReader(bundle.ArtifactBytes), req)
			assertFailure(t, rep, err, ErrInvalidJSON, ReasonInvalidJSON)
		})
	}
}

func TestVerifyFiles_SymlinksRejected(t *testing.T) {
	dir := t.TempDir()
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}
	handoffPath := filepath.Join(dir, "handoff.json")
	artifactPath := filepath.Join(dir, "artifact.json")
	if err := os.WriteFile(handoffPath, bundle.HandoffJSON, 0o600); err != nil {
		t.Fatalf("write handoff: %v", err)
	}
	if err := os.WriteFile(artifactPath, bundle.ArtifactBytes, 0o600); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	handoffLink := filepath.Join(dir, "handoff-link.json")
	artifactLink := filepath.Join(dir, "artifact-link.json")
	if err := os.Symlink(handoffPath, handoffLink); err != nil {
		t.Fatalf("symlink handoff: %v", err)
	}
	if err := os.Symlink(artifactPath, artifactLink); err != nil {
		t.Fatalf("symlink artifact: %v", err)
	}

	rep1, err1 := VerifyFiles(VerifyRequest{
		HandoffPath:        handoffLink,
		ArtifactPath:       artifactPath,
		Slot:               bundle.Slot,
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
	assertFailure(t, rep1, err1, ErrInvalidInput, ReasonHandoffReadError)

	rep2, err2 := VerifyFiles(VerifyRequest{
		HandoffPath:        handoffPath,
		ArtifactPath:       artifactLink,
		Slot:               bundle.Slot,
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
	assertFailure(t, rep2, err2, ErrInvalidInput, ReasonArtifactReadError)
}

func TestVerify_InputSizeBoundsAndSlotValidation(t *testing.T) {
	dir := t.TempDir()
	bundle, err := BuildLocalHandoff(filepath.Join(dir, "store"), DemoConfig{})
	if err != nil {
		t.Fatalf("BuildLocalHandoff: %v", err)
	}

	handoffPath := filepath.Join(dir, "handoff.json")
	artifactPath := filepath.Join(dir, "artifact.json")
	if err := os.WriteFile(handoffPath, bundle.HandoffJSON, 0o600); err != nil {
		t.Fatalf("write handoff: %v", err)
	}
	if err := os.WriteFile(artifactPath, bundle.ArtifactBytes, 0o600); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	t.Run("oversized handoff file rejected", func(t *testing.T) {
		rep, err := VerifyFiles(VerifyRequest{
			HandoffPath:        handoffPath,
			ArtifactPath:       artifactPath,
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
			MaxHandoffBytes:    int64(len(bundle.HandoffJSON)) - 1,
		})
		assertFailure(t, rep, err, ErrHandoffTooLarge, ReasonHandoffTooLarge)
	})

	t.Run("oversized handoff bytes rejected", func(t *testing.T) {
		rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
			MaxHandoffBytes:    128,
		})
		assertFailure(t, rep, err, ErrHandoffTooLarge, ReasonHandoffTooLarge)
	})

	t.Run("oversized artifact file rejected", func(t *testing.T) {
		rep, err := VerifyFiles(VerifyRequest{
			HandoffPath:        handoffPath,
			ArtifactPath:       artifactPath,
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
			MaxArtifactBytes:   int64(len(bundle.ArtifactBytes)) - 1,
		})
		assertFailure(t, rep, err, ErrArtifactTooLarge, ReasonArtifactTooLarge)
	})

	t.Run("oversized artifact stream rejected", func(t *testing.T) {
		rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
			MaxArtifactBytes:   4,
		})
		assertFailure(t, rep, err, ErrArtifactTooLarge, ReasonArtifactTooLarge)
	})

	t.Run("limits exceeding hard ceiling rejected", func(t *testing.T) {
		rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
			MaxHandoffBytes:    HardMaxHandoffBytes + 1,
		})
		assertFailure(t, rep, err, ErrInvalidInput, ReasonInvalidInput)

		rep2, err2 := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
			MaxArtifactBytes:   HardMaxArtifactBytes + 1,
		})
		assertFailure(t, rep2, err2, ErrInvalidInput, ReasonInvalidInput)
	})

	t.Run("directory passed as handoff path rejected", func(t *testing.T) {
		rep, err := VerifyFiles(VerifyRequest{
			HandoffPath:        dir,
			ArtifactPath:       artifactPath,
			Slot:               bundle.Slot,
			ExpectedTaskID:     bundle.ExpectedTaskID,
			ExpectedResultHash: bundle.ExpectedResultHash,
		})
		assertFailure(t, rep, err, ErrInvalidInput, ReasonHandoffReadError)
	})

	t.Run("invalid slot names rejected", func(t *testing.T) {
		for _, badSlot := range []string{"", " lead", "has space", "ctrl\nchar", strings.Repeat("a", MaxSlotNameBytes+1)} {
			rep, err := VerifyBytes(bundle.HandoffJSON, bytes.NewReader(bundle.ArtifactBytes), VerifyRequest{
				Slot:               badSlot,
				ExpectedTaskID:     bundle.ExpectedTaskID,
				ExpectedResultHash: bundle.ExpectedResultHash,
			})
			assertFailure(t, rep, err, ErrSlotSelection, ReasonInvalidSlot)
		}
	})
}

func TestSelectUniqueSlot_RejectsDuplicateMissingAndMalformedDigest(t *testing.T) {
	validDigestA := strings.Repeat("a", 64)
	validDigestB := strings.Repeat("b", 64)

	if _, err := selectUniqueSlot(nil, "artifact"); err == nil || err.Code != ReasonSlotNotFound {
		t.Fatalf("expected slot_not_found for empty artifacts, got %v", err)
	}

	dupArtifacts := []nex.TaskArtifact{
		{Slot: "artifact", Digest: validDigestA},
		{Slot: "artifact", Digest: validDigestB},
	}
	if _, err := selectUniqueSlot(dupArtifacts, "artifact"); err == nil || err.Code != ReasonDuplicateSlot {
		t.Fatalf("expected duplicate_slot for duplicated slot binding, got %v", err)
	}

	badDigestArtifacts := []nex.TaskArtifact{
		{Slot: "artifact", Digest: "not-hex"},
	}
	if _, err := selectUniqueSlot(badDigestArtifacts, "artifact"); err == nil || err.Code != ReasonInvalidSlotDigest {
		t.Fatalf("expected invalid_slot_digest for bad digest, got %v", err)
	}

	multiArtifacts := []nex.TaskArtifact{
		{Slot: "artifact", Digest: validDigestA},
		{Slot: "sbom", Digest: validDigestB},
	}
	got, err := selectUniqueSlot(multiArtifacts, "sbom")
	if err != nil {
		t.Fatalf("expected unique slot match, got %v", err)
	}
	if got.Slot != "sbom" || got.Digest != validDigestB {
		t.Fatalf("unexpected selected slot: %+v", got)
	}
}

func TestRunDemo(t *testing.T) {
	report, err := RunDemo()
	if err != nil {
		t.Fatalf("RunDemo failed: %v", err)
	}
	assertValidAgentReportV1(t, report, StatusOK)
	if !report.Result.Verified || !report.Result.ArtifactDigestMatch {
		t.Fatalf("expected verified demo receipt, got %+v", report.Result)
	}
}

func assertFailure(t *testing.T, report AgentReport, err error, wantKind error, wantCode ReasonCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error (%v / %s), got nil", wantKind, wantCode)
	}
	if !errors.Is(err, wantKind) {
		t.Errorf("error %v does not match errors.Is(..., %v)", err, wantKind)
	}
	var vErr *VerificationError
	if !errors.As(err, &vErr) {
		t.Fatalf("expected *VerificationError, got %T: %v", err, err)
	}
	if vErr.Code != wantCode {
		t.Errorf("reason_code=%q, want %q (err=%v)", vErr.Code, wantCode, err)
	}
	assertValidAgentReportV1(t, report, StatusError)
	if report.Result.Verified {
		t.Errorf("expected report.result.verified=false on error")
	}
	if report.Result.ReasonCode != wantCode {
		t.Errorf("report.result.reason_code=%q, want %q", report.Result.ReasonCode, wantCode)
	}
}

func assertValidAgentReportV1(t *testing.T, report AgentReport, wantStatus ReportStatus) {
	t.Helper()
	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal AgentReport: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(wire, &top); err != nil {
		t.Fatalf("unmarshal AgentReport top-level: %v", err)
	}
	if len(top) != 5 {
		t.Errorf("expected exactly 5 top-level agent-report/v1 keys, got %d: %v", len(top), top)
	}
	for _, key := range []string{"schema", "project", "status", "summary", "result"} {
		if _, ok := top[key]; !ok {
			t.Errorf("missing required agent-report/v1 key %q", key)
		}
	}
	if report.Schema != AgentReportSchema {
		t.Errorf("schema=%q, want %q", report.Schema, AgentReportSchema)
	}
	if report.Project != ProjectName {
		t.Errorf("project=%q, want %q", report.Project, ProjectName)
	}
	if report.Status != wantStatus {
		t.Errorf("status=%q, want %q", report.Status, wantStatus)
	}
	if strings.TrimSpace(report.Summary) == "" {
		t.Errorf("summary must be non-empty")
	}
	trimmedResult := bytes.TrimSpace(top["result"])
	if len(trimmedResult) == 0 || trimmedResult[0] != '{' {
		t.Errorf("result must be a JSON object, got %s", string(trimmedResult))
	}
}

func flipHex(digest string) string {
	if digest == "" {
		return "0"
	}
	if digest[0] == '0' {
		return "1" + digest[1:]
	}
	return "0" + digest[1:]
}

func cloneHandoff(t *testing.T, h nex.TaskHandoff) nex.TaskHandoff {
	t.Helper()
	raw := mustMarshal(t, h)
	var out nex.TaskHandoff
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("cloneHandoff unmarshal: %v", err)
	}
	return out
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}
