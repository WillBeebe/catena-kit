package speculum

import (
	"errors"
	"fmt"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex"
)

// CompareOptions configures an in-memory or file-backed comparison of two
// independently signed attestations against separately pinned Ed25519 keys.
type CompareOptions struct {
	AttestationA           *AttestationEnvelope
	KeyA                   nex.Public
	AttestationB           *AttestationEnvelope
	KeyB                   nex.Public
	ArtifactPathA          string
	ArtifactPathB          string
	SharedArtifactPath     string
	RequireFiles           bool
	ExpectedSourceRevision string
	ExpectedRecipeDigest   string
	ExpectedRecipeFile     string
}

// CompareFilesOptions configures a file-path based comparison of two
// attestations and their separately pinned public key files.
type CompareFilesOptions struct {
	AttestationPathA       string
	KeyPathA               string
	AttestationPathB       string
	KeyPathB               string
	ArtifactPathA          string
	ArtifactPathB          string
	SharedArtifactPath     string
	RequireFiles           bool
	ExpectedSourceRevision string
	ExpectedRecipeDigest   string
	ExpectedRecipeFile     string
}

// VerifySingleOptions configures offline verification of one signed attestation
// against a separately pinned public key and optional local artifact/expectations.
type VerifySingleOptions struct {
	AttestationPath        string
	KeyPath                string
	ArtifactPath           string
	ExpectedSourceRevision string
	ExpectedRecipeDigest   string
	ExpectedRecipeFile     string
}

// SingleVerificationReport is the result of verifying one signed attestation.
type SingleVerificationReport struct {
	Verified    bool               `json:"verified"`
	Attestation AttestationSummary `json:"attestation"`
	FileCheck   *FileCheck         `json:"file_check,omitempty"`
	Issues      []Issue            `json:"issues,omitempty"`
}

// VerifySingleFile verifies a single attestation file against a pinned public
// key file and optional artifact file and expected source/recipe metadata.
func VerifySingleFile(opts VerifySingleOptions) SingleVerificationReport {
	var rep SingleVerificationReport

	expRecipe, err := resolveOptionalRecipeDigest(opts.ExpectedRecipeDigest, opts.ExpectedRecipeFile)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyError(err), Detail: err.Error()})
		return rep
	}
	if opts.ExpectedSourceRevision != "" {
		if err := validateTextField("expected_source_revision", opts.ExpectedSourceRevision, MaxSourceRevisionBytes); err != nil {
			rep.Issues = append(rep.Issues, Issue{Code: classifyError(err), Detail: err.Error()})
			return rep
		}
	}

	pubFile, err := LoadPublicKey(opts.KeyPath)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyKeyError(err), Detail: fmt.Sprintf("load pinned key: %v", err)})
		return rep
	}
	env, err := LoadAttestation(opts.AttestationPath)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyLoadError(err), Detail: fmt.Sprintf("load attestation: %v", err)})
		return rep
	}
	att, pktHash, err := VerifyAttestation(&env, pubFile.Public)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyVerifyError(err), Detail: err.Error()})
		return rep
	}

	rep.Attestation = summarizeAttestation(att, pktHash)

	if opts.ExpectedSourceRevision != "" && att.SourceRevision != opts.ExpectedSourceRevision {
		rep.Issues = append(rep.Issues, Issue{
			Code:   ReasonExpectedSourceMismatch,
			Detail: fmt.Sprintf("attested source_revision %q does not match expected %q", att.SourceRevision, opts.ExpectedSourceRevision),
		})
	}
	if expRecipe != "" && att.RecipeDigest != expRecipe {
		rep.Issues = append(rep.Issues, Issue{
			Code:   ReasonExpectedRecipeMismatch,
			Detail: fmt.Sprintf("attested recipe_digest %s does not match expected %s", att.RecipeDigest, expRecipe),
		})
	}

	if opts.ArtifactPath != "" {
		fc, issue := checkLocalArtifact("artifact", opts.ArtifactPath, att)
		rep.FileCheck = &fc
		if issue != nil {
			rep.Issues = append(rep.Issues, *issue)
		}
	}

	rep.Verified = len(rep.Issues) == 0
	return rep
}

// CompareFiles loads two separately pinned public keys and two attestations
// from disk and runs Compare.
func CompareFiles(opts CompareFilesOptions) ComparisonReport {
	var issues []Issue

	var keyA, keyB nex.Public
	var keyAOK, keyBOK bool

	if strings.TrimSpace(opts.KeyPathA) == "" {
		issues = append(issues, Issue{Side: "a", Code: ReasonMissingData, Detail: "pinned key path A is required"})
	} else if pk, err := LoadPublicKey(opts.KeyPathA); err != nil {
		issues = append(issues, Issue{Side: "a", Code: classifyKeyError(err), Detail: fmt.Sprintf("load pinned key A: %v", err)})
	} else {
		keyA = pk.Public
		keyAOK = true
	}

	if strings.TrimSpace(opts.KeyPathB) == "" {
		issues = append(issues, Issue{Side: "b", Code: ReasonMissingData, Detail: "pinned key path B is required"})
	} else if pk, err := LoadPublicKey(opts.KeyPathB); err != nil {
		issues = append(issues, Issue{Side: "b", Code: classifyKeyError(err), Detail: fmt.Sprintf("load pinned key B: %v", err)})
	} else {
		keyB = pk.Public
		keyBOK = true
	}

	var envA, envB *AttestationEnvelope
	if strings.TrimSpace(opts.AttestationPathA) == "" {
		issues = append(issues, Issue{Side: "a", Code: ReasonMissingData, Detail: "attestation path A is required"})
	} else if loaded, err := LoadAttestation(opts.AttestationPathA); err != nil {
		issues = append(issues, Issue{Side: "a", Code: classifyLoadError(err), Detail: fmt.Sprintf("load attestation A: %v", err)})
	} else {
		envA = &loaded
	}

	if strings.TrimSpace(opts.AttestationPathB) == "" {
		issues = append(issues, Issue{Side: "b", Code: ReasonMissingData, Detail: "attestation path B is required"})
	} else if loaded, err := LoadAttestation(opts.AttestationPathB); err != nil {
		issues = append(issues, Issue{Side: "b", Code: classifyLoadError(err), Detail: fmt.Sprintf("load attestation B: %v", err)})
	} else {
		envB = &loaded
	}

	if len(issues) > 0 {
		// Also surface same-signer immediately if both keys loaded cleanly.
		distinct := false
		if keyAOK && keyBOK {
			if SameSigner(keyA, keyB) {
				issues = append(issues, Issue{Code: ReasonSameSigner, Detail: "pinned keys A and B belong to the same Ed25519 signer"})
			} else {
				distinct = true
			}
		}
		return unverifiableReport(issues, distinct, AttestationSummary{}, AttestationSummary{}, opts.ExpectedSourceRevision, opts.ExpectedRecipeDigest)
	}

	return Compare(CompareOptions{
		AttestationA:           envA,
		KeyA:                   keyA,
		AttestationB:           envB,
		KeyB:                   keyB,
		ArtifactPathA:          opts.ArtifactPathA,
		ArtifactPathB:          opts.ArtifactPathB,
		SharedArtifactPath:     opts.SharedArtifactPath,
		RequireFiles:           opts.RequireFiles,
		ExpectedSourceRevision: opts.ExpectedSourceRevision,
		ExpectedRecipeDigest:   opts.ExpectedRecipeDigest,
		ExpectedRecipeFile:     opts.ExpectedRecipeFile,
	})
}

// Compare verifies two independently signed attestations against separately
// pinned Ed25519 keys, enforces distinct signers and matching source/recipe
// inputs, verifies and byte-compares actual artifact files when supplied, and
// strictly separates VerdictSignedMismatch from VerdictUnverifiable.
func Compare(opts CompareOptions) ComparisonReport {
	var issues []Issue

	expRecipe, err := resolveOptionalRecipeDigest(opts.ExpectedRecipeDigest, opts.ExpectedRecipeFile)
	if err != nil {
		issues = append(issues, Issue{Code: classifyError(err), Detail: fmt.Sprintf("expected recipe: %v", err)})
	}
	if opts.ExpectedSourceRevision != "" {
		if err := validateTextField("expected_source_revision", opts.ExpectedSourceRevision, MaxSourceRevisionBytes); err != nil {
			issues = append(issues, Issue{Code: classifyError(err), Detail: err.Error()})
		}
	}

	if opts.SharedArtifactPath != "" && (opts.ArtifactPathA != "" || opts.ArtifactPathB != "") {
		issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: "cannot combine shared artifact path with per-side artifact paths"})
	}
	if opts.RequireFiles && opts.SharedArtifactPath == "" && (opts.ArtifactPathA == "" || opts.ArtifactPathB == "") {
		issues = append(issues, Issue{Code: ReasonMissingData, Detail: "actual artifact files are required (--artifact-a and --artifact-b, or --artifact)"})
	}

	keyAOK := true
	if err := ValidatePublicKey(opts.KeyA); err != nil {
		keyAOK = false
		issues = append(issues, Issue{Side: "a", Code: ReasonInvalidKey, Detail: fmt.Sprintf("pinned key A invalid: %v", err)})
	}
	keyBOK := true
	if err := ValidatePublicKey(opts.KeyB); err != nil {
		keyBOK = false
		issues = append(issues, Issue{Side: "b", Code: ReasonInvalidKey, Detail: fmt.Sprintf("pinned key B invalid: %v", err)})
	}

	distinctSigners := false
	if keyAOK && keyBOK {
		if SameSigner(opts.KeyA, opts.KeyB) {
			issues = append(issues, Issue{Code: ReasonSameSigner, Detail: "pinned keys A and B belong to the same Ed25519 signer; independent reproduction requires two distinct builders"})
		} else {
			distinctSigners = true
		}
	}

	var sumA, sumB AttestationSummary
	var attA, attB Attestation
	var attAOK, attBOK bool

	if opts.AttestationA == nil {
		issues = append(issues, Issue{Side: "a", Code: ReasonMissingData, Detail: "attestation A is missing"})
	} else if keyAOK {
		verified, pktHash, err := VerifyAttestation(opts.AttestationA, opts.KeyA)
		if err != nil {
			issues = append(issues, Issue{Side: "a", Code: classifyVerifyError(err), Detail: fmt.Sprintf("verify attestation A: %v", err)})
		} else {
			attA = verified
			attAOK = true
			sumA = summarizeAttestation(verified, pktHash)
		}
	}

	if opts.AttestationB == nil {
		issues = append(issues, Issue{Side: "b", Code: ReasonMissingData, Detail: "attestation B is missing"})
	} else if keyBOK {
		verified, pktHash, err := VerifyAttestation(opts.AttestationB, opts.KeyB)
		if err != nil {
			issues = append(issues, Issue{Side: "b", Code: classifyVerifyError(err), Detail: fmt.Sprintf("verify attestation B: %v", err)})
		} else {
			attB = verified
			attBOK = true
			sumB = summarizeAttestation(verified, pktHash)
		}
	}

	// Defense in depth: verify signer IDs and Ed25519 fingerprints in payloads are distinct.
	if attAOK && attBOK && (attA.SignerID == attB.SignerID || attA.SignerEd25519Hash == attB.SignerEd25519Hash) {
		distinctSigners = false
		if !hasReason(issues, ReasonSameSigner) {
			issues = append(issues, Issue{Code: ReasonSameSigner, Detail: "attestations A and B share the same signer identity"})
		}
	}

	sourceMatch := false
	recipeMatch := false
	if attAOK && attBOK {
		if attA.SourceRevision == attB.SourceRevision {
			sourceMatch = true
		} else {
			issues = append(issues, Issue{
				Code:   ReasonSourceRevisionMismatch,
				Detail: fmt.Sprintf("source_revision mismatch: A=%q vs B=%q", attA.SourceRevision, attB.SourceRevision),
			})
		}

		if attA.RecipeDigest == attB.RecipeDigest {
			recipeMatch = true
		} else {
			issues = append(issues, Issue{
				Code:   ReasonRecipeDigestMismatch,
				Detail: fmt.Sprintf("recipe_digest mismatch: A=%s vs B=%s", attA.RecipeDigest, attB.RecipeDigest),
			})
		}

		if opts.ExpectedSourceRevision != "" {
			if attA.SourceRevision != opts.ExpectedSourceRevision {
				sourceMatch = false
				issues = append(issues, Issue{
					Side:   "a",
					Code:   ReasonExpectedSourceMismatch,
					Detail: fmt.Sprintf("attestation A source_revision %q does not match expected %q", attA.SourceRevision, opts.ExpectedSourceRevision),
				})
			}
			if attB.SourceRevision != opts.ExpectedSourceRevision {
				sourceMatch = false
				issues = append(issues, Issue{
					Side:   "b",
					Code:   ReasonExpectedSourceMismatch,
					Detail: fmt.Sprintf("attestation B source_revision %q does not match expected %q", attB.SourceRevision, opts.ExpectedSourceRevision),
				})
			}
		}

		if expRecipe != "" {
			if attA.RecipeDigest != expRecipe {
				recipeMatch = false
				issues = append(issues, Issue{
					Side:   "a",
					Code:   ReasonExpectedRecipeMismatch,
					Detail: fmt.Sprintf("attestation A recipe_digest %s does not match expected %s", attA.RecipeDigest, expRecipe),
				})
			}
			if attB.RecipeDigest != expRecipe {
				recipeMatch = false
				issues = append(issues, Issue{
					Side:   "b",
					Code:   ReasonExpectedRecipeMismatch,
					Detail: fmt.Sprintf("attestation B recipe_digest %s does not match expected %s", attB.RecipeDigest, expRecipe),
				})
			}
		}
	}

	// If any cryptographic, signer-independence, or source/recipe precondition failed,
	// stop before classifying as signed_mismatch.
	if len(issues) > 0 {
		rep := unverifiableReport(issues, distinctSigners, sumA, sumB, opts.ExpectedSourceRevision, expRecipe)
		rep.SourceRevisionMatch = sourceMatch
		rep.RecipeDigestMatch = recipeMatch
		return rep
	}

	attestedMatch := attA.ArtifactSHA256 == attB.ArtifactSHA256 && attA.ArtifactSize == attB.ArtifactSize

	var fileChecks []FileCheck
	var fileComp *FileComparison
	filesCompared := false

	if opts.SharedArtifactPath != "" {
		fd, err := HashFile(opts.SharedArtifactPath)
		if err != nil {
			issues = append(issues, Issue{
				Side:   "shared",
				Code:   classifyFileError(err),
				Detail: fmt.Sprintf("hash shared artifact %s: %v", opts.SharedArtifactPath, err),
			})
		} else {
			matchA := fd.SHA256 == attA.ArtifactSHA256 && fd.Size == attA.ArtifactSize
			matchB := fd.SHA256 == attB.ArtifactSHA256 && fd.Size == attB.ArtifactSize
			fileChecks = append(fileChecks,
				FileCheck{
					Side:            "a",
					Path:            opts.SharedArtifactPath,
					ActualSHA256:    fd.SHA256,
					ActualSize:      fd.Size,
					MatchesAttested: matchA,
					Detail:          fileMatchDetail("A", matchA),
				},
				FileCheck{
					Side:            "b",
					Path:            opts.SharedArtifactPath,
					ActualSHA256:    fd.SHA256,
					ActualSize:      fd.Size,
					MatchesAttested: matchB,
					Detail:          fileMatchDetail("B", matchB),
				},
			)
			filesCompared = true
			if attestedMatch && (!matchA || !matchB) {
				issues = append(issues, Issue{
					Side:   "shared",
					Code:   ReasonArtifactFileMismatch,
					Detail: fmt.Sprintf("local artifact %s (sha256=%s, size=%d) does not match agreed attestations (sha256=%s, size=%d)", opts.SharedArtifactPath, fd.SHA256, fd.Size, attA.ArtifactSHA256, attA.ArtifactSize),
				})
			} else if !attestedMatch && !matchA && !matchB {
				issues = append(issues, Issue{
					Side:   "shared",
					Code:   ReasonArtifactFileMismatch,
					Detail: fmt.Sprintf("local artifact %s (sha256=%s, size=%d) matches neither attestation A (%s) nor attestation B (%s)", opts.SharedArtifactPath, fd.SHA256, fd.Size, attA.ArtifactSHA256, attB.ArtifactSHA256),
				})
			}
		}
	} else {
		if opts.ArtifactPathA != "" {
			fc, issue := checkLocalArtifact("a", opts.ArtifactPathA, attA)
			fileChecks = append(fileChecks, fc)
			if issue != nil {
				issues = append(issues, *issue)
			}
		}
		if opts.ArtifactPathB != "" {
			fc, issue := checkLocalArtifact("b", opts.ArtifactPathB, attB)
			fileChecks = append(fileChecks, fc)
			if issue != nil {
				issues = append(issues, *issue)
			}
		}

		// When both local files are present and match their respective signed
		// attestations, perform a direct streaming byte-for-byte comparison.
		if len(issues) == 0 && opts.ArtifactPathA != "" && opts.ArtifactPathB != "" {
			comp, err := CompareFilesStreaming(opts.ArtifactPathA, opts.ArtifactPathB)
			if err != nil {
				issues = append(issues, Issue{
					Code:   classifyFileError(err),
					Detail: fmt.Sprintf("compare local artifacts: %v", err),
				})
			} else {
				// Re-check against attested digests to guard against TOCTOU file mutation.
				if comp.SHA256A != attA.ArtifactSHA256 || comp.SizeA != attA.ArtifactSize {
					issues = append(issues, Issue{
						Side:   "a",
						Code:   ReasonArtifactFileMismatch,
						Detail: "local artifact A changed during comparison and no longer matches attestation A",
					})
				}
				if comp.SHA256B != attB.ArtifactSHA256 || comp.SizeB != attB.ArtifactSize {
					issues = append(issues, Issue{
						Side:   "b",
						Code:   ReasonArtifactFileMismatch,
						Detail: "local artifact B changed during comparison and no longer matches attestation B",
					})
				}
				if attestedMatch && !comp.ByteEqual {
					issues = append(issues, Issue{
						Code:   ReasonArtifactFileMismatch,
						Detail: "actual artifact files are not byte-equal despite matching attested digests",
					})
				}
				fileComp = &comp
				filesCompared = true
			}
		}
	}

	if len(issues) > 0 {
		rep := unverifiableReport(issues, distinctSigners, sumA, sumB, opts.ExpectedSourceRevision, expRecipe)
		rep.SourceRevisionMatch = sourceMatch
		rep.RecipeDigestMatch = recipeMatch
		rep.SourceRevision = attA.SourceRevision
		rep.RecipeDigest = attA.RecipeDigest
		rep.FileChecks = fileChecks
		rep.FileComparison = fileComp
		rep.FilesCompared = filesCompared
		return rep
	}

	if attestedMatch {
		summary := fmt.Sprintf("Independent reproduction verified: two distinct pinned builders attested identical artifact %s (%d bytes) for source %s.", attA.ArtifactSHA256[:12], attA.ArtifactSize, attA.SourceRevision)
		if filesCompared {
			summary = fmt.Sprintf("Independent reproduction verified with local files: two distinct pinned builders and actual files match %s (%d bytes) for source %s.", attA.ArtifactSHA256[:12], attA.ArtifactSize, attA.SourceRevision)
		}
		return ComparisonReport{
			Schema:               ComparisonReportSchema,
			Verdict:              VerdictReproduced,
			Status:               StatusOK,
			Summary:              summary,
			DistinctSigners:      true,
			SourceRevisionMatch:  true,
			RecipeDigestMatch:    true,
			ArtifactDigestMatch:  true,
			FilesCompared:        filesCompared,
			SourceRevision:       attA.SourceRevision,
			RecipeDigest:         attA.RecipeDigest,
			ExpectedSource:       opts.ExpectedSourceRevision,
			ExpectedRecipeDigest: expRecipe,
			AttestationA:         sumA,
			AttestationB:         sumB,
			FileChecks:           fileChecks,
			FileComparison:       fileComp,
		}
	}

	// Both attestations are cryptographically valid under distinct pinned keys,
	// agree on source_revision and recipe_digest (and expectations), and any
	// per-side actual files match their own attestations — yet the produced
	// artifacts differ. This is a verified SIGNED MISMATCH, distinct from
	// unverifiable inputs.
	var firstDiff *int64
	if fileComp != nil && fileComp.FirstDiffOffset != nil {
		v := *fileComp.FirstDiffOffset
		firstDiff = &v
	}
	mismatch := &SignedMismatchDetail{
		SourceRevision:  attA.SourceRevision,
		RecipeDigest:    attA.RecipeDigest,
		ArtifactSHA256A: attA.ArtifactSHA256,
		ArtifactSizeA:   attA.ArtifactSize,
		ArtifactSHA256B: attB.ArtifactSHA256,
		ArtifactSizeB:   attB.ArtifactSize,
		SignerIDA:       attA.SignerID,
		SignerIDB:       attB.SignerID,
		FirstDiffOffset: firstDiff,
	}
	summary := fmt.Sprintf("Signed mismatch: two distinct pinned builders produced different artifacts (%s vs %s) for identical source %s and recipe %s.", attA.ArtifactSHA256[:12], attB.ArtifactSHA256[:12], attA.SourceRevision, attA.RecipeDigest[:12])
	if firstDiff != nil {
		summary = fmt.Sprintf("Signed mismatch: two distinct pinned builders produced different artifacts (%s vs %s, first differing byte at offset %d) for identical source %s and recipe %s.", attA.ArtifactSHA256[:12], attB.ArtifactSHA256[:12], *firstDiff, attA.SourceRevision, attA.RecipeDigest[:12])
	}
	return ComparisonReport{
		Schema:               ComparisonReportSchema,
		Verdict:              VerdictSignedMismatch,
		Status:               StatusAttention,
		Summary:              summary,
		DistinctSigners:      true,
		SourceRevisionMatch:  true,
		RecipeDigestMatch:    true,
		ArtifactDigestMatch:  false,
		FilesCompared:        filesCompared,
		SourceRevision:       attA.SourceRevision,
		RecipeDigest:         attA.RecipeDigest,
		ExpectedSource:       opts.ExpectedSourceRevision,
		ExpectedRecipeDigest: expRecipe,
		AttestationA:         sumA,
		AttestationB:         sumB,
		FileChecks:           fileChecks,
		FileComparison:       fileComp,
		SignedMismatch:       mismatch,
	}
}

func unverifiableReport(issues []Issue, distinctSigners bool, sumA, sumB AttestationSummary, expSource, expRecipe string) ComparisonReport {
	codes := make([]string, 0, len(issues))
	seen := make(map[ReasonCode]struct{}, len(issues))
	for _, iss := range issues {
		if _, ok := seen[iss.Code]; !ok {
			seen[iss.Code] = struct{}{}
			codes = append(codes, string(iss.Code))
		}
	}
	summary := fmt.Sprintf("Unverifiable reproduction inputs (%s): %s", strings.Join(codes, ", "), issues[0].Detail)
	return ComparisonReport{
		Schema:               ComparisonReportSchema,
		Verdict:              VerdictUnverifiable,
		Status:               StatusError,
		Summary:              summary,
		DistinctSigners:      distinctSigners,
		ExpectedSource:       expSource,
		ExpectedRecipeDigest: expRecipe,
		AttestationA:         sumA,
		AttestationB:         sumB,
		Issues:               issues,
	}
}

func summarizeAttestation(att Attestation, pktHash string) AttestationSummary {
	return AttestationSummary{
		Verified:          true,
		SignerID:          att.SignerID,
		SignerEd25519Hash: att.SignerEd25519Hash,
		BuilderLabel:      att.BuilderLabel,
		ArtifactName:      att.ArtifactName,
		ArtifactSHA256:    att.ArtifactSHA256,
		ArtifactSize:      att.ArtifactSize,
		SourceRevision:    att.SourceRevision,
		RecipeDigest:      att.RecipeDigest,
		CreatedAtUTC:      att.CreatedAtUTC,
		PacketHash:        pktHash,
	}
}

func checkLocalArtifact(side, path string, att Attestation) (FileCheck, *Issue) {
	fd, err := HashFile(path)
	if err != nil {
		fc := FileCheck{
			Side:            side,
			Path:            path,
			MatchesAttested: false,
			Detail:          err.Error(),
		}
		iss := Issue{
			Side:   side,
			Code:   classifyFileError(err),
			Detail: fmt.Sprintf("artifact %s (%s): %v", strings.ToUpper(side), path, err),
		}
		return fc, &iss
	}
	match := fd.SHA256 == att.ArtifactSHA256 && fd.Size == att.ArtifactSize
	if !match {
		detail := fmt.Sprintf("local file sha256=%s size=%d does not match attested sha256=%s size=%d", fd.SHA256, fd.Size, att.ArtifactSHA256, att.ArtifactSize)
		fc := FileCheck{
			Side:            side,
			Path:            path,
			ActualSHA256:    fd.SHA256,
			ActualSize:      fd.Size,
			MatchesAttested: false,
			Detail:          detail,
		}
		iss := Issue{
			Side:   side,
			Code:   ReasonArtifactFileMismatch,
			Detail: fmt.Sprintf("artifact %s (%s): %s", strings.ToUpper(side), path, detail),
		}
		return fc, &iss
	}
	return FileCheck{
		Side:            side,
		Path:            path,
		ActualSHA256:    fd.SHA256,
		ActualSize:      fd.Size,
		MatchesAttested: true,
		Detail:          "matches signed attestation",
	}, nil
}

func fileMatchDetail(sideLabel string, matched bool) string {
	if matched {
		return fmt.Sprintf("matches attestation %s", sideLabel)
	}
	return fmt.Sprintf("does not match attestation %s", sideLabel)
}

func resolveOptionalRecipeDigest(digest, file string) (string, error) {
	if digest == "" && file == "" {
		return "", nil
	}
	return resolveRecipeDigest(digest, file)
}

func hasReason(issues []Issue, code ReasonCode) bool {
	for _, iss := range issues {
		if iss.Code == code {
			return true
		}
	}
	return false
}

func classifyError(err error) ReasonCode {
	switch {
	case errors.Is(err, ErrMissingData):
		return ReasonMissingData
	case errors.Is(err, ErrInvalidKey):
		return ReasonInvalidKey
	case errors.Is(err, ErrSignatureInvalid):
		return ReasonSignatureInvalid
	case errors.Is(err, ErrTamperedAttestation):
		return ReasonTamperedAttestation
	default:
		return ReasonInvalidInput
	}
}

func classifyKeyError(err error) ReasonCode {
	switch {
	case errors.Is(err, ErrMissingData):
		return ReasonMissingData
	case errors.Is(err, ErrInvalidInput):
		return ReasonInvalidJSON
	default:
		return ReasonInvalidKey
	}
}

func classifyLoadError(err error) ReasonCode {
	switch {
	case errors.Is(err, ErrMissingData):
		return ReasonMissingData
	case errors.Is(err, ErrInvalidInput):
		return ReasonInvalidJSON
	default:
		return ReasonInvalidAttestation
	}
}

func classifyVerifyError(err error) ReasonCode {
	switch {
	case errors.Is(err, ErrMissingData):
		return ReasonMissingData
	case errors.Is(err, ErrInvalidKey):
		return ReasonInvalidKey
	case errors.Is(err, ErrSignatureInvalid):
		return ReasonSignatureInvalid
	case errors.Is(err, ErrTamperedAttestation):
		return ReasonTamperedAttestation
	default:
		return ReasonInvalidAttestation
	}
}

func classifyFileError(err error) ReasonCode {
	if errors.Is(err, ErrMissingData) {
		return ReasonArtifactFileMissing
	}
	return ReasonInvalidInput
}
