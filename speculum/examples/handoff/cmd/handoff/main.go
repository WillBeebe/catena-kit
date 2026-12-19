// Command handoff verifies exported Nexum v3 TaskHandoff proofs against
// separately supplied task/result pins and local artifact files, emitting
// Legatus-compatible agent-report/v1 JSON receipts (project="speculum").
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/WillBeebe/catena-kit/speculum/examples/handoff"
)

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "sample":
		return runSample(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Speculum Nexum v3 TaskHandoff Verifier (offline exported proofs)

Usage:
  handoff verify --handoff <path> --artifact <path> --slot <name> \
                 --expected-task-id <hex64> --expected-result-hash <hex64> \
                 [--max-handoff-bytes <n>] [--max-artifact-bytes <n>] [--out <path>]

  handoff demo   [--out <path>]
  handoff sample --out-dir <dir>
  handoff help

Subcommands:
  verify   Verify an exported JSON nex.TaskHandoff with separately supplied
           task/result pins, require accepted outcome and exactly one chosen
           named slot, check local artifact SHA-256, and emit an agent-report/v1
           JSON receipt (project="speculum").
  demo     Run a real, local Nexum v3 coordination lifecycle using public
           Nexum APIs, export and verify the handoff offline, and emit a single
           agent-report/v1 JSON receipt on stdout.
  sample   Generate a real local handoff.json and artifact in --out-dir and
           print the separately recorded coordinator pins as JSON.

Exit codes:
  0  Verification or command succeeded (agent-report status "ok")
  1  Verification or runtime failure (agent-report status "error")
  2  CLI usage error
`)
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		handoffPath        string
		artifactPath       string
		slot               string
		expectedTaskID     string
		expectedResultHash string
		maxHandoffBytes    int64
		maxArtifactBytes   int64
		outPath            string
	)

	fs.StringVar(&handoffPath, "handoff", "", "path to exported JSON nex.TaskHandoff file (required)")
	fs.StringVar(&artifactPath, "artifact", "", "path to local artifact file to hash and verify (required)")
	fs.StringVar(&slot, "slot", "", "chosen named artifact slot in verified TaskResult (required)")
	fs.StringVar(&expectedTaskID, "expected-task-id", "", "separately supplied 64-hex lowercase task ID pin (required)")
	fs.StringVar(&expectedResultHash, "expected-result-hash", "", "separately supplied 64-hex lowercase result hash pin (required)")
	fs.Int64Var(&maxHandoffBytes, "max-handoff-bytes", handoff.DefaultMaxHandoffBytes, "maximum handoff JSON file size in bytes")
	fs.Int64Var(&maxArtifactBytes, "max-artifact-bytes", handoff.DefaultMaxArtifactBytes, "maximum local artifact file size in bytes")
	fs.StringVar(&outPath, "out", "", "optional path to write agent-report/v1 JSON instead of stdout")
	fs.StringVar(&outPath, "o", "", "alias for --out")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "verify: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	var missing []string
	if strings.TrimSpace(handoffPath) == "" {
		missing = append(missing, "--handoff")
	}
	if strings.TrimSpace(artifactPath) == "" {
		missing = append(missing, "--artifact")
	}
	if strings.TrimSpace(slot) == "" {
		missing = append(missing, "--slot")
	}
	if strings.TrimSpace(expectedTaskID) == "" {
		missing = append(missing, "--expected-task-id")
	}
	if strings.TrimSpace(expectedResultHash) == "" {
		missing = append(missing, "--expected-result-hash")
	}
	if len(missing) > 0 {
		fmt.Fprintf(stderr, "verify: missing required flag(s): %s\n", strings.Join(missing, ", "))
		return exitUsage
	}
	if strings.TrimSpace(outPath) != "" {
		if sameTargetPath(outPath, handoffPath) || sameTargetPath(outPath, artifactPath) {
			fmt.Fprintln(stderr, "verify: --out path must not alias --handoff or --artifact input paths")
			return exitUsage
		}
	}

	report, verifyErr := handoff.VerifyFiles(handoff.VerifyRequest{
		HandoffPath:        handoffPath,
		ArtifactPath:       artifactPath,
		Slot:               slot,
		ExpectedTaskID:     expectedTaskID,
		ExpectedResultHash: expectedResultHash,
		MaxHandoffBytes:    maxHandoffBytes,
		MaxArtifactBytes:   maxArtifactBytes,
	})

	if err := writeJSONOutput(report, outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "verify: write output: %v\n", err)
		return exitFail
	}
	if verifyErr != nil {
		return exitFail
	}
	return exitOK
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var outPath string
	fs.StringVar(&outPath, "out", "", "optional path to write agent-report/v1 JSON instead of stdout")
	fs.StringVar(&outPath, "o", "", "alias for --out")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "demo: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	report, err := handoff.RunDemo()
	if err != nil {
		fmt.Fprintf(stderr, "demo: %v\n", err)
		return exitFail
	}
	if err := writeJSONOutput(report, outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "demo: write output: %v\n", err)
		return exitFail
	}
	return exitOK
}

func runSample(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var outDir string
	fs.StringVar(&outDir, "out-dir", "", "directory where sample handoff.json and artifact will be written (required)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sample: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if strings.TrimSpace(outDir) == "" {
		fmt.Fprintln(stderr, "sample: missing required flag: --out-dir")
		return exitUsage
	}

	exported, err := handoff.ExportSampleToDir(outDir)
	if err != nil {
		fmt.Fprintf(stderr, "sample: %v\n", err)
		return exitFail
	}
	if err := writeJSONOutput(exported, "", stdout); err != nil {
		fmt.Fprintf(stderr, "sample: write output: %v\n", err)
		return exitFail
	}
	return exitOK
}

func writeJSONOutput(v any, outPath string, stdout io.Writer) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}

	if strings.TrimSpace(outPath) == "" {
		_, err := stdout.Write(buf.Bytes())
		return err
	}

	if linfo, err := os.Lstat(outPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through symlink %q", filepath.Clean(outPath))
		}
		if !linfo.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", filepath.Clean(outPath))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".handoff-report-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sameTargetPath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil && filepath.Clean(absA) == filepath.Clean(absB) {
		return true
	}
	infoA, errA := os.Lstat(a)
	infoB, errB := os.Lstat(b)
	if errA == nil && errB == nil && os.SameFile(infoA, infoB) {
		return true
	}
	return false
}
