package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/catena-kit/speculum"
)

const (
	exitOK             = 0
	exitError          = 1
	exitSignedMismatch = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return emitError(stdout, "Missing subcommand. Run 'speculum help' for usage.", map[string]any{
			"usage": "speculum <demo|keygen|digest|attest|verify|compare|help>",
		})
	}

	switch args[0] {
	case "help", "-h", "--help":
		writeUsage(stdout)
		return exitOK
	case "demo":
		return runDemo(args[1:], stdout)
	case "keygen":
		return runKeygen(args[1:], stdout)
	case "digest":
		return runDigest(args[1:], stdout)
	case "attest":
		return runAttest(args[1:], stdout)
	case "verify":
		return runVerify(args[1:], stdout)
	case "compare":
		return runCompare(args[1:], stdout)
	default:
		return emitError(stdout, fmt.Sprintf("Unknown subcommand %q. Run 'speculum help' for usage.", args[0]), map[string]any{
			"subcommand": args[0],
		})
	}
}

func runDemo(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid demo flags: %v", err), map[string]any{"command": "demo"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "demo accepts no positional arguments.", map[string]any{"command": "demo"})
	}

	res, err := speculum.RunDemo()
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Speculum demo failed: %v", err), map[string]any{"command": "demo"})
	}

	summary := fmt.Sprintf(
		"Verified independent reproduction (%s), separated signed mismatch (offset %d) from unverifiable inputs, and passed %d/%d negative checks offline.",
		res.Reproduced.ArtifactSHA256A[:12],
		*res.SignedMismatch.FirstDiffOffset,
		len(res.NegativeChecks),
		len(res.NegativeChecks),
	)
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: summary,
		Result:  res,
	}, false, exitOK)
}

func runKeygen(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	outPrivate := fs.String("out-private", "", "Output path for private identity JSON (0600)")
	outPublic := fs.String("out-public", "", "Output path for pinned public key JSON (0644)")
	label := fs.String("label", "", "Optional builder label")
	force := fs.Bool("force", false, "Overwrite existing key files")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid keygen flags: %v", err), map[string]any{"command": "keygen"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "keygen accepts no positional arguments.", map[string]any{"command": "keygen"})
	}
	if err := rejectBlankExplicitFlags(fs, "out-private", "out-public", "label"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "keygen"})
	}
	if strings.TrimSpace(*outPrivate) == "" || strings.TrimSpace(*outPublic) == "" {
		return emitError(stdout, "keygen requires both --out-private and --out-public.", map[string]any{"command": "keygen"})
	}

	priv, pub, err := speculum.GenerateKeyPair(*label, time.Now().UTC())
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to generate keypair: %v", err), map[string]any{"command": "keygen"})
	}
	if err := speculum.WriteKeyPair(*outPrivate, *outPublic, priv, pub, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write keypair: %v", err), map[string]any{
			"command":     "keygen",
			"out_private": *outPrivate,
			"out_public":  *outPublic,
		})
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Generated Nexum v3 Ed25519 identity %s and wrote pinned public key.", pub.PublicID[:12]),
		Result: map[string]any{
			"command":        "keygen",
			"label":          pub.Label,
			"public_id":      pub.PublicID,
			"ed25519_sha256": pub.Ed25519SHA256,
			"private_path":   *outPrivate,
			"public_path":    *outPublic,
			"created_at_utc": pub.CreatedAtUTC,
		},
	}, *pretty, exitOK)
}

func runDigest(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("digest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	filePath := fs.String("file", "", "Path to local regular file to hash")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid digest flags: %v", err), map[string]any{"command": "digest"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "digest accepts no positional arguments.", map[string]any{"command": "digest"})
	}
	if err := rejectBlankExplicitFlags(fs, "file"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "digest"})
	}
	if strings.TrimSpace(*filePath) == "" {
		return emitError(stdout, "digest requires --file.", map[string]any{"command": "digest"})
	}

	fd, err := speculum.HashFile(*filePath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to hash file: %v", err), map[string]any{
			"command": "digest",
			"file":    *filePath,
		})
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Computed SHA-256 %s (%d bytes) for %s.", fd.SHA256[:12], fd.Size, filepath.Base(*filePath)),
		Result: map[string]any{
			"command": "digest",
			"file":    *filePath,
			"sha256":  fd.SHA256,
			"size":    fd.Size,
		},
	}, *pretty, exitOK)
}

func runAttest(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	keyPath := fs.String("key", "", "Path to builder private key JSON")
	artifactPath := fs.String("artifact", "", "Path to local built artifact file")
	artifactName := fs.String("artifact-name", "", "Optional logical artifact name (defaults to basename)")
	sourceRev := fs.String("source-revision", "", "Exact source revision identifier (e.g. git commit SHA)")
	recipeDigest := fs.String("recipe-digest", "", "64-char lowercase hex SHA-256 digest of build recipe")
	recipeFile := fs.String("recipe-file", "", "Path to local build recipe file to hash (mutually exclusive with --recipe-digest)")
	recipeNote := fs.String("recipe-note", "", "Optional human-readable build recipe note")
	builderLabel := fs.String("builder", "", "Optional builder label (defaults to key label)")
	outPath := fs.String("out", "", "Output path for signed attestation JSON")
	force := fs.Bool("force", false, "Overwrite existing attestation file")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid attest flags: %v", err), map[string]any{"command": "attest"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "attest accepts no positional arguments.", map[string]any{"command": "attest"})
	}
	if err := rejectBlankExplicitFlags(fs, "key", "artifact", "artifact-name", "source-revision", "recipe-digest", "recipe-file", "recipe-note", "builder", "out"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "attest"})
	}
	if strings.TrimSpace(*outPath) == "" {
		return emitError(stdout, "attest requires --out.", map[string]any{"command": "attest"})
	}

	kf, err := speculum.LoadPrivateKey(*keyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load private key: %v", err), map[string]any{
			"command": "attest",
			"key":     *keyPath,
		})
	}

	label := *builderLabel
	if label == "" {
		label = kf.Label
	}

	env, err := speculum.AttestFile(speculum.AttestOptions{
		Identity:       kf.Identity,
		ArtifactPath:   *artifactPath,
		ArtifactName:   *artifactName,
		SourceRevision: *sourceRev,
		RecipeDigest:   *recipeDigest,
		RecipeFile:     *recipeFile,
		RecipeNote:     *recipeNote,
		BuilderLabel:   label,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to create attestation: %v", err), map[string]any{
			"command": "attest",
		})
	}

	if err := speculum.WriteAttestation(*outPath, env, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write attestation: %v", err), map[string]any{
			"command": "attest",
			"out":     *outPath,
		})
	}

	pktHash, _ := env.Proof.TryPacketHash()
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Signed attestation for %s (%s, %d bytes) by %s.", env.Payload.ArtifactName, env.Payload.ArtifactSHA256[:12], env.Payload.ArtifactSize, env.Payload.SignerID[:12]),
		Result: map[string]any{
			"command":         "attest",
			"out":             *outPath,
			"artifact_name":   env.Payload.ArtifactName,
			"artifact_sha256": env.Payload.ArtifactSHA256,
			"artifact_size":   env.Payload.ArtifactSize,
			"source_revision": env.Payload.SourceRevision,
			"recipe_digest":   env.Payload.RecipeDigest,
			"signer_id":       env.Payload.SignerID,
			"packet_hash":     pktHash,
			"created_at_utc":  env.Payload.CreatedAtUTC,
		},
	}, *pretty, exitOK)
}

func runVerify(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	attPath := fs.String("attestation", "", "Path to signed attestation JSON")
	keyPath := fs.String("key", "", "Path to separately pinned public key JSON")
	artifactPath := fs.String("artifact", "", "Optional path to local artifact file to check against attestation")
	expectSource := fs.String("expect-source", "", "Optional expected source revision")
	expectRecipeDigest := fs.String("expect-recipe-digest", "", "Optional expected 64-char lowercase hex recipe digest")
	expectRecipeFile := fs.String("expect-recipe-file", "", "Optional expected build recipe file")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid verify flags: %v", err), map[string]any{"command": "verify"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "verify accepts no positional arguments.", map[string]any{"command": "verify"})
	}
	if err := rejectBlankExplicitFlags(fs, "attestation", "key", "artifact", "expect-source", "expect-recipe-digest", "expect-recipe-file"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}

	rep := speculum.VerifySingleFile(speculum.VerifySingleOptions{
		AttestationPath:        *attPath,
		KeyPath:                *keyPath,
		ArtifactPath:           *artifactPath,
		ExpectedSourceRevision: *expectSource,
		ExpectedRecipeDigest:   *expectRecipeDigest,
		ExpectedRecipeFile:     *expectRecipeFile,
	})
	if !rep.Verified {
		msg := "Attestation verification failed."
		if len(rep.Issues) > 0 {
			msg = fmt.Sprintf("Attestation verification failed (%s): %s", rep.Issues[0].Code, rep.Issues[0].Detail)
		}
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusError,
			Summary: msg,
			Result:  rep,
		}, *pretty, exitError)
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Verified attestation for %s (%s) signed by pinned key %s.", rep.Attestation.ArtifactName, rep.Attestation.ArtifactSHA256[:12], rep.Attestation.SignerID[:12]),
		Result:  rep,
	}, *pretty, exitOK)
}

func runCompare(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	attA := fs.String("attestation-a", "", "Path to builder A signed attestation JSON")
	keyA := fs.String("key-a", "", "Path to separately pinned public key JSON for builder A")
	attB := fs.String("attestation-b", "", "Path to builder B signed attestation JSON")
	keyB := fs.String("key-b", "", "Path to separately pinned public key JSON for builder B")
	artifactA := fs.String("artifact-a", "", "Optional path to local artifact built by builder A")
	artifactB := fs.String("artifact-b", "", "Optional path to local artifact built by builder B")
	sharedArtifact := fs.String("artifact", "", "Optional single local artifact to check against both attestations")
	requireFiles := fs.Bool("require-files", false, "Require actual local artifact files to be supplied and verified")
	expectSource := fs.String("expect-source", "", "Optional expected source revision pinned by verifier")
	expectRecipeDigest := fs.String("expect-recipe-digest", "", "Optional expected 64-char lowercase hex recipe digest")
	expectRecipeFile := fs.String("expect-recipe-file", "", "Optional expected build recipe file")
	outPath := fs.String("out", "", "Optional path to write the agent-report/v1 JSON output")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid compare flags: %v", err), map[string]any{"command": "compare"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "compare accepts no positional arguments.", map[string]any{"command": "compare"})
	}
	if err := rejectBlankExplicitFlags(fs, "attestation-a", "key-a", "attestation-b", "key-b", "artifact-a", "artifact-b", "artifact", "expect-source", "expect-recipe-digest", "expect-recipe-file", "out"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "compare"})
	}

	comp := speculum.CompareFiles(speculum.CompareFilesOptions{
		AttestationPathA:       *attA,
		KeyPathA:               *keyA,
		AttestationPathB:       *attB,
		KeyPathB:               *keyB,
		ArtifactPathA:          *artifactA,
		ArtifactPathB:          *artifactB,
		SharedArtifactPath:     *sharedArtifact,
		RequireFiles:           *requireFiles,
		ExpectedSourceRevision: *expectSource,
		ExpectedRecipeDigest:   *expectRecipeDigest,
		ExpectedRecipeFile:     *expectRecipeFile,
	})

	report := speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  comp.Status,
		Summary: comp.Summary,
		Result:  comp,
	}

	if strings.TrimSpace(*outPath) != "" {
		if err := writeReportFile(*outPath, report, *pretty, *force); err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to write report output: %v", err), map[string]any{
				"command": "compare",
				"out":     *outPath,
			})
		}
	}

	code := exitError
	switch comp.Verdict {
	case speculum.VerdictReproduced:
		code = exitOK
	case speculum.VerdictSignedMismatch:
		code = exitSignedMismatch
	default:
		code = exitError
	}
	return emitReport(stdout, report, *pretty, code)
}

func emitError(stdout io.Writer, summary string, result any) int {
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusError,
		Summary: summary,
		Result:  result,
	}, false, exitError)
}

func emitReport(w io.Writer, report speculum.AgentReport, pretty bool, exitCode int) int {
	var data []byte
	var err error
	if pretty {
		data, err = json.MarshalIndent(report, "", "  ")
	} else {
		data, err = json.Marshal(report)
	}
	if err != nil {
		fmt.Fprintf(w, "{\"schema\":%q,\"project\":%q,\"status\":\"error\",\"summary\":\"failed to encode JSON report\",\"result\":{}}\n", speculum.AgentReportSchema, speculum.ProjectName)
		return exitError
	}
	data = append(data, '\n')
	_, _ = w.Write(data)
	return exitCode
}

func rejectBlankExplicitFlags(fs *flag.FlagSet, names ...string) error {
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[n] = struct{}{}
	}
	var blankErr error
	fs.Visit(func(f *flag.Flag) {
		if blankErr != nil {
			return
		}
		if _, ok := want[f.Name]; !ok {
			return
		}
		if strings.TrimSpace(f.Value.String()) == "" {
			blankErr = fmt.Errorf("flag --%s must not be empty or whitespace", f.Name)
		}
	})
	return blankErr
}

func writeReportFile(path string, report speculum.AgentReport, pretty, force bool) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing to write through symlink: %s", speculum.ErrInvalidInput, path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: output path is not a regular file: %s", speculum.ErrInvalidInput, path)
		}
		if !force {
			return fmt.Errorf("%w: %s", speculum.ErrFileExists, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	var data []byte
	var err error
	if pretty {
		data, err = json.MarshalIndent(report, "", "  ")
	} else {
		data, err = json.Marshal(report)
	}
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%w: %s", speculum.ErrFileExists, path)
			}
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		return f.Close()
	}
	tmp, err := os.CreateTemp(dir, ".speculum-report-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, `speculum - independent build reproduction attestations and verification

Usage:
  speculum demo
  speculum keygen  --out-private <priv.json> --out-public <pub.json> [--label <name>] [--force] [--pretty]
  speculum digest  --file <path> [--pretty]
  speculum attest  --key <priv.json> --artifact <file> --source-revision <rev>
                   (--recipe-digest <sha256> | --recipe-file <path>) --out <att.json>
                   [--artifact-name <name>] [--builder <label>] [--recipe-note <note>] [--force] [--pretty]
  speculum verify  --attestation <att.json> --key <pub.json>
                   [--artifact <file>] [--expect-source <rev>]
                   [--expect-recipe-digest <sha256> | --expect-recipe-file <path>] [--pretty]
  speculum compare --attestation-a <a.json> --key-a <pub-a.json>
                   --attestation-b <b.json> --key-b <pub-b.json>
                   [--artifact-a <file-a> --artifact-b <file-b> | --artifact <file>]
                   [--require-files] [--expect-source <rev>]
                   [--expect-recipe-digest <sha256> | --expect-recipe-file <path>]
                   [--out <report.json>] [--force] [--pretty]

Exit codes:
  0  Success / Verdict "reproduced" (agent-report status "ok")
  1  Error / Verdict "unverifiable" (agent-report status "error")
  2  Verdict "signed_mismatch" (agent-report status "attention")

Security note:
  speculum never executes build commands or user-supplied binaries.`)
}
