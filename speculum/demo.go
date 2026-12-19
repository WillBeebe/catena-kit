package speculum

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DemoNegativeCheck summarizes one verified rejection check in RunDemo.
type DemoNegativeCheck struct {
	Name        string       `json:"name"`
	Verdict     Verdict      `json:"verdict"`
	Status      ReportStatus `json:"status"`
	ReasonCodes []ReasonCode `json:"reason_codes"`
	Passed      bool         `json:"passed"`
}

// DemoScenarioSummary summarizes a positive or signed-mismatch scenario in RunDemo.
type DemoScenarioSummary struct {
	Verdict         Verdict      `json:"verdict"`
	Status          ReportStatus `json:"status"`
	ArtifactSHA256A string       `json:"artifact_sha256_a"`
	ArtifactSHA256B string       `json:"artifact_sha256_b"`
	FilesCompared   bool         `json:"files_compared"`
	FirstDiffOffset *int64       `json:"first_diff_offset,omitempty"`
}

// DemoResult is the structured result payload emitted by `speculum demo` inside
// the Legatus-compatible agent-report/v1 envelope.
type DemoResult struct {
	NexumProofMode   string              `json:"nexum_proof_mode"`
	SourceRevision   string              `json:"source_revision"`
	RecipeDigest     string              `json:"recipe_digest"`
	BuilderAPublicID string              `json:"builder_a_public_id"`
	BuilderBPublicID string              `json:"builder_b_public_id"`
	Reproduced       DemoScenarioSummary `json:"reproduced"`
	SignedMismatch   DemoScenarioSummary `json:"signed_mismatch"`
	NegativeChecks   []DemoNegativeCheck `json:"negative_checks"`
}

// RunDemo runs a complete offline, zero-network, zero-command-execution
// demonstration of speculum using temporary files that are removed before
// returning.
func RunDemo() (DemoResult, error) {
	tmpDir, err := os.MkdirTemp("", "speculum-demo-*")
	if err != nil {
		return DemoResult{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	now := time.Date(2026, 12, 13, 21, 30, 0, 0, time.UTC)

	privA, pubA, err := GenerateKeyPair("builder-alpha", now)
	if err != nil {
		return DemoResult{}, err
	}
	privB, pubB, err := GenerateKeyPair("builder-beta", now)
	if err != nil {
		return DemoResult{}, err
	}

	privAPath := filepath.Join(tmpDir, "builder-alpha.private.json")
	pubAPath := filepath.Join(tmpDir, "builder-alpha.public.json")
	privBPath := filepath.Join(tmpDir, "builder-beta.private.json")
	pubBPath := filepath.Join(tmpDir, "builder-beta.public.json")

	if err := WriteKeyPair(privAPath, pubAPath, privA, pubA, false); err != nil {
		return DemoResult{}, err
	}
	if err := WriteKeyPair(privBPath, pubBPath, privB, pubB, false); err != nil {
		return DemoResult{}, err
	}

	loadedPrivA, err := LoadPrivateKey(privAPath)
	if err != nil {
		return DemoResult{}, err
	}
	loadedPrivB, err := LoadPrivateKey(privBPath)
	if err != nil {
		return DemoResult{}, err
	}

	const sourceRev = "git:4a7f9c12e8b031d6f5c2a9b4710e8d3f2c6a91b0"
	recipePath := filepath.Join(tmpDir, "build-recipe.txt")
	recipeContent := "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags=\"-buildid=\" ./cmd/example\n"
	if err := os.WriteFile(recipePath, []byte(recipeContent), 0o644); err != nil {
		return DemoResult{}, err
	}
	recipeDigest, err := HashFile(recipePath)
	if err != nil {
		return DemoResult{}, err
	}

	otherRecipePath := filepath.Join(tmpDir, "other-recipe.txt")
	if err := os.WriteFile(otherRecipePath, []byte("CGO_ENABLED=1 go build ./cmd/example\n"), 0o644); err != nil {
		return DemoResult{}, err
	}

	// Deterministic artifact bytes produced independently by builder A and builder B.
	artifactBytes := []byte("SPECULUM-DEMO-BINARY\x00v1.0.0\x00reproducible-payload-section-0001\n")
	divergentBytes := append([]byte(nil), artifactBytes...)
	divergentBytes[len(divergentBytes)-2] = '2' // 1-byte non-reproducible drift

	artAPath := filepath.Join(tmpDir, "example-alpha.bin")
	artBPath := filepath.Join(tmpDir, "example-beta.bin")
	artDivergentPath := filepath.Join(tmpDir, "example-beta-divergent.bin")
	artModifiedPath := filepath.Join(tmpDir, "example-modified.bin")

	if err := os.WriteFile(artAPath, artifactBytes, 0o644); err != nil {
		return DemoResult{}, err
	}
	if err := os.WriteFile(artBPath, artifactBytes, 0o644); err != nil {
		return DemoResult{}, err
	}
	if err := os.WriteFile(artDivergentPath, divergentBytes, 0o644); err != nil {
		return DemoResult{}, err
	}
	if err := os.WriteFile(artModifiedPath, append(append([]byte(nil), artifactBytes...), '!'), 0o644); err != nil {
		return DemoResult{}, err
	}

	attA, err := AttestFile(AttestOptions{
		Identity:       loadedPrivA.Identity,
		ArtifactPath:   artAPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		RecipeNote:     "go build -trimpath -buildvcs=false -ldflags=-buildid=",
		BuilderLabel:   "builder-alpha",
		Now:            now,
	})
	if err != nil {
		return DemoResult{}, err
	}
	attB, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		RecipeNote:     "go build -trimpath -buildvcs=false -ldflags=-buildid=",
		BuilderLabel:   "builder-beta",
		Now:            now.Add(5 * time.Second),
	})
	if err != nil {
		return DemoResult{}, err
	}
	attBDivergent, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artDivergentPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		RecipeNote:     "go build -trimpath -buildvcs=false -ldflags=-buildid=",
		BuilderLabel:   "builder-beta",
		Now:            now.Add(10 * time.Second),
	})
	if err != nil {
		return DemoResult{}, err
	}

	attAPath := filepath.Join(tmpDir, "attest-alpha.json")
	attBPath := filepath.Join(tmpDir, "attest-beta.json")
	attBDivPath := filepath.Join(tmpDir, "attest-beta-divergent.json")
	if err := WriteAttestation(attAPath, attA, false); err != nil {
		return DemoResult{}, err
	}
	if err := WriteAttestation(attBPath, attB, false); err != nil {
		return DemoResult{}, err
	}
	if err := WriteAttestation(attBDivPath, attBDivergent, false); err != nil {
		return DemoResult{}, err
	}

	// 1. Positive reproduction with actual files compared byte-for-byte.
	repro := CompareFiles(CompareFilesOptions{
		AttestationPathA:       attAPath,
		KeyPathA:               pubAPath,
		AttestationPathB:       attBPath,
		KeyPathB:               pubBPath,
		ArtifactPathA:          artAPath,
		ArtifactPathB:          artBPath,
		RequireFiles:           true,
		ExpectedSourceRevision: sourceRev,
		ExpectedRecipeFile:     recipePath,
	})
	if repro.Verdict != VerdictReproduced || repro.Status != StatusOK || !repro.FilesCompared {
		return DemoResult{}, fmt.Errorf("demo positive check failed: verdict=%s summary=%s", repro.Verdict, repro.Summary)
	}

	// 2. Signed mismatch: two valid distinct builders on identical source & recipe
	// produced divergent bytes (reported separately from unverifiable).
	mismatch := CompareFiles(CompareFilesOptions{
		AttestationPathA:       attAPath,
		KeyPathA:               pubAPath,
		AttestationPathB:       attBDivPath,
		KeyPathB:               pubBPath,
		ArtifactPathA:          artAPath,
		ArtifactPathB:          artDivergentPath,
		RequireFiles:           true,
		ExpectedSourceRevision: sourceRev,
		ExpectedRecipeFile:     recipePath,
	})
	if mismatch.Verdict != VerdictSignedMismatch || mismatch.Status != StatusAttention || mismatch.SignedMismatch == nil || mismatch.SignedMismatch.FirstDiffOffset == nil {
		return DemoResult{}, fmt.Errorf("demo signed_mismatch check failed: verdict=%s summary=%s", mismatch.Verdict, mismatch.Summary)
	}

	// 3. Negative checks verifying unverifiable classification.
	var negChecks []DemoNegativeCheck

	// 3a. Same signer rejected.
	sameSignerRep := CompareFiles(CompareFilesOptions{
		AttestationPathA: attAPath,
		KeyPathA:         pubAPath,
		AttestationPathB: attAPath,
		KeyPathB:         pubAPath,
	})
	negChecks = append(negChecks, evalNegativeCheck("same_signer", sameSignerRep, ReasonSameSigner))

	// 3b. Wrong source revision rejected.
	attWrongSrc, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "example",
		SourceRevision: "git:0000000000000000000000000000000000000000",
		RecipeFile:     recipePath,
		Now:            now,
	})
	if err != nil {
		return DemoResult{}, err
	}
	wrongSrcRep := Compare(CompareOptions{
		AttestationA: &attA,
		KeyA:         pubA.Public,
		AttestationB: &attWrongSrc,
		KeyB:         pubB.Public,
	})
	negChecks = append(negChecks, evalNegativeCheck("wrong_source_revision", wrongSrcRep, ReasonSourceRevisionMismatch))

	// 3c. Wrong build recipe rejected.
	attWrongRecipe, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     otherRecipePath,
		Now:            now,
	})
	if err != nil {
		return DemoResult{}, err
	}
	wrongRecipeRep := Compare(CompareOptions{
		AttestationA: &attA,
		KeyA:         pubA.Public,
		AttestationB: &attWrongRecipe,
		KeyB:         pubB.Public,
	})
	negChecks = append(negChecks, evalNegativeCheck("wrong_recipe_digest", wrongRecipeRep, ReasonRecipeDigestMismatch))

	// 3d. Tampered attestation rejected.
	tampered := attB
	tampered.Payload.BuilderLabel = "tampered-builder"
	tamperRep := Compare(CompareOptions{
		AttestationA: &attA,
		KeyA:         pubA.Public,
		AttestationB: &tampered,
		KeyB:         pubB.Public,
	})
	negChecks = append(negChecks, evalNegativeCheck("tampered_attestation", tamperRep, ReasonTamperedAttestation))

	// 3e. Missing data rejected.
	missingRep := CompareFiles(CompareFilesOptions{
		AttestationPathA: attAPath,
		KeyPathA:         pubAPath,
		AttestationPathB: filepath.Join(tmpDir, "does-not-exist.json"),
		KeyPathB:         pubBPath,
	})
	negChecks = append(negChecks, evalNegativeCheck("missing_data", missingRep, ReasonMissingData))

	// 3f. Local artifact file mismatch rejected as unverifiable (not signed_mismatch).
	fileMismatchRep := CompareFiles(CompareFilesOptions{
		AttestationPathA: attAPath,
		KeyPathA:         pubAPath,
		AttestationPathB: attBPath,
		KeyPathB:         pubBPath,
		ArtifactPathA:    artAPath,
		ArtifactPathB:    artModifiedPath,
		RequireFiles:     true,
	})
	negChecks = append(negChecks, evalNegativeCheck("local_artifact_file_mismatch", fileMismatchRep, ReasonArtifactFileMismatch))

	for _, nc := range negChecks {
		if !nc.Passed {
			return DemoResult{}, fmt.Errorf("demo negative check %q failed (verdict=%s, codes=%v)", nc.Name, nc.Verdict, nc.ReasonCodes)
		}
	}

	return DemoResult{
		NexumProofMode:   "nexum/v3 SignedPacket (PacketKindArtifact, Ed25519)",
		SourceRevision:   sourceRev,
		RecipeDigest:     recipeDigest.SHA256,
		BuilderAPublicID: pubA.PublicID,
		BuilderBPublicID: pubB.PublicID,
		Reproduced: DemoScenarioSummary{
			Verdict:         repro.Verdict,
			Status:          repro.Status,
			ArtifactSHA256A: repro.AttestationA.ArtifactSHA256,
			ArtifactSHA256B: repro.AttestationB.ArtifactSHA256,
			FilesCompared:   repro.FilesCompared,
		},
		SignedMismatch: DemoScenarioSummary{
			Verdict:         mismatch.Verdict,
			Status:          mismatch.Status,
			ArtifactSHA256A: mismatch.SignedMismatch.ArtifactSHA256A,
			ArtifactSHA256B: mismatch.SignedMismatch.ArtifactSHA256B,
			FilesCompared:   mismatch.FilesCompared,
			FirstDiffOffset: mismatch.SignedMismatch.FirstDiffOffset,
		},
		NegativeChecks: negChecks,
	}, nil
}

func evalNegativeCheck(name string, rep ComparisonReport, wantCode ReasonCode) DemoNegativeCheck {
	codes := make([]ReasonCode, 0, len(rep.Issues))
	found := false
	for _, iss := range rep.Issues {
		codes = append(codes, iss.Code)
		if iss.Code == wantCode {
			found = true
		}
	}
	return DemoNegativeCheck{
		Name:        name,
		Verdict:     rep.Verdict,
		Status:      rep.Status,
		ReasonCodes: codes,
		Passed:      rep.Verdict == VerdictUnverifiable && rep.Status == StatusError && found,
	}
}
