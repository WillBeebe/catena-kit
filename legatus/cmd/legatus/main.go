package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/WillBeebe/catena-kit/legatus"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "render":
		return runRender(args[1:], stdin, stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdin, stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "legatus: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `legatus — offline local operator console for agent-report/v1 reports

Usage:
  legatus demo
  legatus render -out <file.html> [flags] [report.json ...]
  legatus validate [flags] [report.json ...]
  legatus help

Subcommands:
  demo      Run offline synthetic self-check and print one agent-report/v1 JSON object to stdout.
  render    Generate a standalone, light, responsive HTML dashboard from report JSON files.
  validate  Validate report JSON files against agent-report/v1 and report diagnostics.

Render flags:
  -out, -o <path>        Required output HTML file path.
  -dir <path>            Optional directory of regular *.json report files (sorted lexically).
  -stdin                 Also read one JSON report from standard input.
  -title <text>          Custom dashboard title.
  -dedupe <policy>       Duplicate handling: keep (default), first, or last.
  -at <RFC3339>          Optional explicit UTC evaluation timestamp for action-expiry checks.
  -strict                Fail with exit code 1 without writing HTML if any input is invalid.
  -self-report <path>    Write Legatus's own agent-report/v1 JSON summary to <path>.

Validate flags:
  -dir <path>            Optional directory of regular *.json report files (sorted lexically).
  -stdin                 Also read one JSON report from standard input.
  -at <RFC3339>          Optional explicit UTC evaluation timestamp for action-expiry checks.
  -no-duplicates         Exit 1 if duplicate project reports are detected.
  -strict-events         Exit 1 if any nexum/event/v1 chain is invalid or any action is expired/changed/invalid.
  -allow-empty           Allow zero inputs without failing.
  -format <json|text>    Output format (default: json, conforming to agent-report/v1).
`)
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "legatus demo: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	rep, err := legatus.RunDemo()
	if err != nil {
		fmt.Fprintf(stderr, "legatus demo: %v\n", err)
		return exitError
	}
	if err := writeJSONLine(stdout, rep); err != nil {
		fmt.Fprintf(stderr, "legatus demo: write stdout: %v\n", err)
		return exitError
	}
	if rep.Status == legatus.StatusError {
		return exitError
	}
	return exitOK
}

func runRender(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		outPath        string
		outAlias       string
		dirPath        string
		title          string
		dedupeRaw      string
		atRaw          string
		strict         bool
		useStdin       bool
		selfReportPath string
	)
	fs.StringVar(&outPath, "out", "", "output HTML file path (required)")
	fs.StringVar(&outAlias, "o", "", "alias for -out")
	fs.StringVar(&dirPath, "dir", "", "optional directory of *.json reports")
	fs.StringVar(&title, "title", legatus.DefaultTitle, "dashboard title")
	fs.StringVar(&dedupeRaw, "dedupe", string(legatus.DedupeKeep), "duplicate policy: keep, first, or last")
	fs.StringVar(&atRaw, "at", "", "optional RFC3339 evaluation timestamp for action-expiry checks")
	fs.BoolVar(&strict, "strict", false, "exit non-zero without writing HTML if any input is invalid")
	fs.BoolVar(&useStdin, "stdin", false, "also read one report JSON from stdin")
	fs.StringVar(&selfReportPath, "self-report", "", "optional path to write Legatus agent-report/v1 JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	if outPath != "" && outAlias != "" && outPath != outAlias {
		fmt.Fprintf(stderr, "legatus render: conflicting -out (%q) and -o (%q) values\n", outPath, outAlias)
		return exitUsage
	}
	if outPath == "" {
		outPath = outAlias
	}
	if strings.TrimSpace(outPath) == "" {
		fmt.Fprintln(stderr, "legatus render: missing required -out <file.html> flag")
		return exitUsage
	}

	dedupePolicy, err := legatus.ParseDedupePolicy(dedupeRaw)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitUsage
	}

	nowFn, err := parseOptionalClock(atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: invalid -at %q (expected RFC3339): %v\n", atRaw, err)
		return exitUsage
	}

	inputs, fileSources, err := collectInputs(dirPath, fs.Args(), useStdin, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	// Reject aliases between outputs and collected inputs (or symlinks/dirs) before writing anything.
	if err := validateOutputAliases(outPath, selfReportPath, dirPath, fileSources); err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	data := legatus.Ingest(inputs, legatus.Options{
		Title:  title,
		Dedupe: dedupePolicy,
		Now:    nowFn,
	})

	if strict && data.Counts.Invalid > 0 {
		fmt.Fprintf(stderr, "legatus render: strict mode rejected %d invalid input(s):\n", data.Counts.Invalid)
		for _, inv := range data.Invalid {
			fmt.Fprintf(stderr, "  - [%s] %s: %s\n", inv.Code, inv.Provenance.Source, inv.Message)
		}
		return exitError
	}

	htmlBytes, err := legatus.RenderHTMLFile(outPath, data)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	if strings.TrimSpace(selfReportPath) != "" {
		selfRep, err := legatus.BuildSelfReport("render", data, filepath.Clean(outPath), htmlBytes)
		if err != nil {
			fmt.Fprintf(stderr, "legatus render: build self-report: %v\n", err)
			return exitError
		}
		if err := writeJSONFile(selfReportPath, selfRep); err != nil {
			fmt.Fprintf(stderr, "legatus render: write self-report: %v\n", err)
			return exitError
		}
	}

	fmt.Fprintf(
		stdout,
		"Rendered %s (%d bytes): %d valid (%d ok, %d attention, %d error), %d duplicate, %d invalid [fleet=%s]\n",
		outPath,
		len(htmlBytes),
		data.Counts.Valid,
		data.Counts.OK,
		data.Counts.Attention,
		data.Counts.Error,
		data.Counts.Duplicates,
		data.Counts.Invalid,
		data.FleetStatus,
	)
	return exitOK
}

func runValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dirPath      string
		atRaw        string
		useStdin     bool
		noDuplicates bool
		strictEvents bool
		allowEmpty   bool
		format       string
	)
	fs.StringVar(&dirPath, "dir", "", "optional directory of *.json reports")
	fs.StringVar(&atRaw, "at", "", "optional RFC3339 evaluation timestamp for action-expiry checks")
	fs.BoolVar(&useStdin, "stdin", false, "also read one report JSON from stdin")
	fs.BoolVar(&noDuplicates, "no-duplicates", false, "fail if duplicate project reports are detected")
	fs.BoolVar(&strictEvents, "strict-events", false, "fail if any nexum/event/v1 chain is invalid or any action is expired/changed/invalid")
	fs.BoolVar(&allowEmpty, "allow-empty", false, "succeed when zero inputs are provided")
	fs.StringVar(&format, "format", "json", "output format: json or text")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	if format != "json" && format != "text" {
		fmt.Fprintf(stderr, "legatus validate: invalid -format %q (allowed: json, text)\n", format)
		return exitUsage
	}

	nowFn, err := parseOptionalClock(atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "legatus validate: invalid -at %q (expected RFC3339): %v\n", atRaw, err)
		return exitUsage
	}

	inputs, _, err := collectInputs(dirPath, fs.Args(), useStdin, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "legatus validate: %v\n", err)
		return exitError
	}
	if len(inputs) == 0 && !allowEmpty {
		fmt.Fprintln(stderr, "legatus validate: no report inputs provided (pass file paths, -dir, -stdin, or -allow-empty)")
		return exitUsage
	}

	data := legatus.Ingest(inputs, legatus.Options{
		Dedupe:         legatus.DedupeKeep,
		SkipFormatting: true,
		Now:            nowFn,
	})

	eventAlert := data.Counts.InvalidEventChains > 0 ||
		data.Counts.ExpiredActions > 0 ||
		data.Counts.ChangedActions > 0 ||
		data.Counts.InvalidActionExpiries > 0
	failed := data.Counts.Invalid > 0 || (noDuplicates && data.Counts.Duplicates > 0) || (strictEvents && eventAlert)

	switch format {
	case "json":
		rep, err := legatus.BuildSelfReport("validate", data, "", nil)
		if err != nil {
			fmt.Fprintf(stderr, "legatus validate: build report: %v\n", err)
			return exitError
		}
		if failed && rep.Status == legatus.StatusOK {
			rep.Status = legatus.StatusAttention
		}
		if err := writeJSONLine(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "legatus validate: write stdout: %v\n", err)
			return exitError
		}
	case "text":
		fmt.Fprintf(
			stdout,
			"Validated %d input(s): %d valid, %d duplicate, %d invalid (fleet=%s)\n",
			data.Counts.TotalInputs,
			data.Counts.Valid,
			data.Counts.Duplicates,
			data.Counts.Invalid,
			data.FleetStatus,
		)
		for _, inv := range data.Invalid {
			fmt.Fprintf(stdout, "  INVALID [%s] %s: %s\n", inv.Code, inv.Provenance.Source, inv.Message)
		}
		for _, r := range data.Reports {
			if r.IsDuplicate() {
				fmt.Fprintf(stdout, "  DUPLICATE [%s] %s (project=%s, of #%d)\n", r.DuplicateKind, r.Provenance.Source, r.Report.Project, r.DuplicateOfIndex)
			}
			if r.EventChain != nil && r.EventChain.Status == legatus.EventChainInvalid {
				fmt.Fprintf(stdout, "  EVENT_CHAIN [invalid] %s (project=%s): %s\n", r.Provenance.Source, r.Report.Project, r.EventChain.Error)
			}
			if r.ActionExpiry != nil {
				for _, item := range r.ActionExpiry.Items {
					if item.Status != legatus.ActionExpiryActive {
						fmt.Fprintf(stdout, "  ACTION_EXPIRY [%s] %s (project=%s, action=%s): %s\n", item.Status, r.Provenance.Source, r.Report.Project, item.Action, item.Detail)
					}
				}
			}
		}
	}

	if failed {
		return exitError
	}
	return exitOK
}

func parseOptionalClock(raw string) (func() time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	fixed := parsed.UTC()
	return func() time.Time { return fixed }, nil
}

func collectInputs(dirPath string, fileArgs []string, useStdin bool, stdin io.Reader) ([]legatus.Input, []string, error) {
	var inputs []legatus.Input
	var fileSources []string

	if strings.TrimSpace(dirPath) != "" {
		dirInputs, err := legatus.ReadDirInputs(dirPath, legatus.DefaultMaxInputBytes)
		if err != nil {
			return nil, nil, err
		}
		for _, in := range dirInputs {
			inputs = append(inputs, in)
			fileSources = append(fileSources, in.Source)
		}
	}
	for _, p := range fileArgs {
		in := legatus.ReadFileInput(p, legatus.DefaultMaxInputBytes)
		inputs = append(inputs, in)
		fileSources = append(fileSources, p)
	}
	if useStdin {
		inputs = append(inputs, legatus.ReadLimited(stdin, "<stdin>", legatus.DefaultMaxInputBytes))
	}
	return inputs, fileSources, nil
}

type namedPath struct {
	label string
	raw   string
	canon string
	info  os.FileInfo
}

func validateOutputAliases(outPath, selfReportPath, dirPath string, inputPaths []string) error {
	outputs := []namedPath{}

	addOutput := func(label, raw string) error {
		if strings.TrimSpace(raw) == "" {
			return nil
		}
		if err := ensureSafeOutputFile(label, raw); err != nil {
			return err
		}
		np, err := resolveNamedPath(label, raw)
		if err != nil {
			return err
		}
		outputs = append(outputs, np)
		return nil
	}

	if err := addOutput("-out", outPath); err != nil {
		return err
	}
	if err := addOutput("-self-report", selfReportPath); err != nil {
		return err
	}

	// Check outputs against each other (e.g. -out and -self-report pointing to the same file).
	for i := 0; i < len(outputs); i++ {
		for j := i + 1; j < len(outputs); j++ {
			if pathsAlias(outputs[i], outputs[j]) {
				return fmt.Errorf("output paths %s (%q) and %s (%q) refer to the same target", outputs[i].label, outputs[i].raw, outputs[j].label, outputs[j].raw)
			}
		}
	}

	// Check every output against -dir and every collected input path.
	var protected []namedPath
	if strings.TrimSpace(dirPath) != "" {
		if np, err := resolveNamedPath("-dir", dirPath); err == nil {
			protected = append(protected, np)
		}
	}
	for _, inPath := range inputPaths {
		if np, err := resolveNamedPath("input", inPath); err == nil {
			protected = append(protected, np)
		}
	}

	for _, out := range outputs {
		for _, in := range protected {
			if pathsAlias(out, in) {
				return fmt.Errorf("output path %s (%q) aliases %s (%q); refusing to overwrite input", out.label, out.raw, in.label, in.raw)
			}
		}
	}
	return nil
}

func ensureSafeOutputFile(label, path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect %s path %q: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write %s to symlink %q", label, path)
	}
	if info.IsDir() {
		return fmt.Errorf("%s path %q is a directory", label, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to write %s to non-regular file %q", label, path)
	}
	return nil
}

func resolveNamedPath(label, raw string) (namedPath, error) {
	abs, err := filepath.Abs(raw)
	if err != nil {
		return namedPath{}, fmt.Errorf("resolve %s path %q: %w", label, raw, err)
	}
	canon := canonicalizePath(abs)
	info, _ := os.Stat(abs)
	return namedPath{
		label: label,
		raw:   raw,
		canon: canon,
		info:  info,
	}, nil
}

// canonicalizePath resolves symlinks along the deepest existing ancestor of abs
// so relative paths, symlinked parent dirs, and existing targets compare accurately.
func canonicalizePath(abs string) string {
	clean := filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return clean
		}
		tail = append([]string{base}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func pathsAlias(a, b namedPath) bool {
	if a.canon == b.canon {
		return true
	}
	if a.info != nil && b.info != nil && os.SameFile(a.info, b.info) {
		return true
	}
	if (runtime.GOOS == "darwin" || runtime.GOOS == "windows") && strings.EqualFold(a.canon, b.canon) {
		return true
	}
	return false
}

func writeJSONLine(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func writeJSONFile(path string, v any) error {
	if err := ensureSafeOutputFile("-self-report", path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".legatus-report-*.tmp")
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
