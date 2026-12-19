// Command portus copies a locally approved artifact and reports its verification.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/WillBeebe/catena-kit/portus"
)

const usage = `Usage:
  portus demo
  portus receive --source FILE --dest FILE --sha256 HEX --size N [--max-bytes N]

Use a trusted digest and exact byte count. Choose the destination locally.
Exit 2 means the requested byte limit was reached. Repeat without --max-bytes to finish.`

type report struct {
	Schema  string        `json:"schema"`
	Project string        `json:"project"`
	Status  string        `json:"status"`
	Summary string        `json:"summary"`
	Result  portus.Result `json:"result"`
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	var result portus.Result
	var err error
	switch {
	case len(args) == 1 && args[0] == "demo":
		result, err = demo(ctx)
	case len(args) >= 1 && args[0] == "receive":
		result, err = receive(ctx, args[1:], diagnostics)
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		fmt.Fprintln(out, usage)
		return 0
	default:
		fmt.Fprintln(diagnostics, usage)
		return 1
	}
	rep := report{Schema: "agent-report/v1", Project: "portus", Status: "ok", Result: result}
	code := 0
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, portus.ErrInterrupted):
		rep.Status, code = "attention", 2
		rep.Summary = "Partial file saved. Run receive again to finish."
	case err != nil:
		fmt.Fprintln(diagnostics, err)
		rep.Status, code = "error", 1
		rep.Summary = "Transfer failed. See diagnostics for details."
	default:
		if result.AlreadyPublished {
			rep.Summary = "Destination already matches the approved SHA-256 digest."
		} else {
			rep.Summary = fmt.Sprintf("Verified %d bytes against the approved SHA-256 digest.", result.ResumedBytes+result.WrittenBytes)
		}
	}
	if err := json.NewEncoder(out).Encode(rep); err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	return code
}

func receive(ctx context.Context, args []string, diagnostics io.Writer) (portus.Result, error) {
	var a portus.Approval
	var options portus.Options
	flags := flag.NewFlagSet("receive", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	source := flags.String("source", "", "regular file to read")
	dest := flags.String("dest", "", "new local file to publish")
	flags.StringVar(&a.SHA256, "sha256", "", "approved lowercase SHA-256 digest")
	flags.Int64Var(&a.Size, "size", -1, "approved size in bytes")
	flags.Int64Var(&options.MaxBytes, "max-bytes", 0, "maximum new bytes for this run (0 for unlimited)")
	if err := flags.Parse(args); err != nil {
		return portus.Result{}, err
	}
	if flags.NArg() != 0 || *source == "" || *dest == "" || a.Size < 0 || a.SHA256 == "" {
		return portus.Result{}, errors.New(usage)
	}
	listed, err := os.Lstat(*source)
	if err != nil {
		return portus.Result{}, err
	}
	if !listed.Mode().IsRegular() {
		return portus.Result{}, errors.New("expected a regular source file")
	}
	f, err := os.Open(*source)
	if err != nil {
		return portus.Result{}, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(listed, opened) {
		return portus.Result{}, errors.New("source changed while opening")
	}
	return portus.Transfer(ctx, f, *dest, a, options)
}

func demo(ctx context.Context) (portus.Result, error) {
	dir, err := os.MkdirTemp("", "portus-demo-")
	if err != nil {
		return portus.Result{}, err
	}
	defer os.RemoveAll(dir)
	data := bytes.Repeat([]byte("portus-demo-data"), 1<<18)
	a := portus.Approval{Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	dest := filepath.Join(dir, "example.bin")
	const stop = 1 << 20
	first, err := portus.Transfer(ctx, bytes.NewReader(data), dest, a, portus.Options{MaxBytes: stop})
	if !errors.Is(err, portus.ErrInterrupted) || first.WrittenBytes != stop {
		return first, errors.Join(errors.New("demo interruption failed"), err)
	}
	result, err := portus.Transfer(ctx, bytes.NewReader(data), dest, a, portus.Options{})
	if err == nil && result.ResumedBytes != stop {
		return result, errors.New("demo did not resume at the expected offset")
	}
	return result, err
}
