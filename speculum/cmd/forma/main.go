// Command forma plans and builds a single reproducible Go program locally.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/WillBeebe/catena-kit/speculum/forma"
)

type result struct {
	SourceSHA256   string `json:"source_sha256,omitempty"`
	RecipeSHA256   string `json:"recipe_sha256,omitempty"`
	GoVersion      string `json:"go_version,omitempty"`
	ArtifactSHA256 string `json:"artifact_sha256,omitempty"`
	ArtifactBytes  int    `json:"artifact_bytes,omitempty"`
}

type report struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Result  result `json:"result"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	r, err := run(ctx, os.Args[1:])
	stop()
	status := "ok"
	summary := "Created a single-file Go recipe."
	if err != nil {
		status, summary = "error", "Forma could not complete the requested operation."
		fmt.Fprintln(os.Stderr, err)
	} else if os.Args[1] == "demo" {
		summary = "Built the example file digest tool locally for Linux/amd64."
	} else if os.Args[1] == "build" {
		summary = "Matched the local recipe and built the Linux/amd64 artifact."
	}
	if e := json.NewEncoder(os.Stdout).Encode(report{"agent-report/v1", "forma", status, summary, r}); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if err != nil {
		os.Exit(1)
	}
}

const usage = `usage: forma plan --source FILE --out RECIPE
       forma build --source FILE --recipe RECIPE --out BINARY
       forma demo`

func run(ctx context.Context, args []string) (result, error) {
	if len(args) == 0 {
		return result{}, errors.New(usage)
	}
	op := args[0]
	var source, recipe []byte
	var output string
	var err error
	switch op {
	case "demo":
		if len(args) != 1 {
			return result{}, errors.New(usage)
		}
		source = forma.DigestSource()
	case "plan", "build":
		fs := flag.NewFlagSet(op, flag.ContinueOnError)
		src := fs.String("source", "", "single Go main file")
		fs.StringVar(&output, "out", "", "new file to create")
		var spec string
		if op == "build" {
			fs.StringVar(&spec, "recipe", "", "exact Forma recipe")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return result{}, err
		}
		if fs.NArg() != 0 || *src == "" || output == "" || (op == "build" && spec == "") {
			return result{}, errors.New(usage)
		}
		if _, err := os.Lstat(output); err == nil {
			return result{}, fmt.Errorf("%q: %w", output, os.ErrExist)
		} else if !errors.Is(err, os.ErrNotExist) {
			return result{}, err
		}
		source, err = os.ReadFile(*src)
		if err != nil {
			return result{}, err
		}
		if op == "build" {
			recipe, err = os.ReadFile(spec)
			if err != nil {
				return result{}, err
			}
		}
	default:
		return result{}, errors.New(usage)
	}
	if op != "build" {
		recipe, err = forma.Plan(ctx, source)
		if err != nil {
			return result{}, err
		}
	}
	artifact, mode := recipe, os.FileMode(0600)
	r := result{RecipeSHA256: forma.SHA256(recipe), SourceSHA256: forma.SHA256(source)}
	if op != "plan" {
		artifact, err = forma.Build(ctx, source, recipe)
		if err != nil {
			return result{}, err
		}
		mode = 0700
		r.ArtifactSHA256, r.ArtifactBytes = forma.SHA256(artifact), len(artifact)
	}
	var planned forma.Recipe
	if err := json.Unmarshal(recipe, &planned); err != nil {
		return result{}, err
	}
	r.GoVersion = planned.GoVersion
	if output != "" {
		if err := publish(output, artifact, mode); err != nil {
			return result{}, err
		}
	}
	return r, nil
}

// Link a fully written sibling instead of replacing an existing file or symlink.
func publish(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".forma-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}
