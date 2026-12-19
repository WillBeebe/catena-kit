// Package forma describes and builds one operator-chosen, standard-library-only
// Go main file. A recipe is an equality check, never a source of commands.
package forma

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Recipe is encoded as a compact JSON object followed by a single newline.
type Recipe struct {
	Schema       string   `json:"schema"`
	SourceSHA256 string   `json:"source_sha256"`
	GoVersion    string   `json:"go_version"`
	GOOS         string   `json:"goos"`
	GOARCH       string   `json:"goarch"`
	GOAMD64      string   `json:"goamd64"`
	CGOEnabled   bool     `json:"cgo_enabled"`
	BuildFlags   []string `json:"build_flags"`
}

// SHA256 returns the lowercase hex digest of b without a prefix.
func SHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Plan returns the exact recipe bytes for source under the local Go toolchain.
func Plan(ctx context.Context, source []byte) ([]byte, error) {
	return prepare(ctx, source, nil, false)
}

// Build refuses to compile unless recipe exactly matches the local plan.
// It returns a Linux/amd64 executable without running it.
func Build(ctx context.Context, source, recipe []byte) ([]byte, error) {
	return prepare(ctx, source, recipe, true)
}

func prepare(ctx context.Context, source, expected []byte, build bool) ([]byte, error) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", source, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	if f.Name.Name != "main" {
		return nil, errors.New("source must be a Go main package")
	}
	for _, group := range f.Comments {
		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, "//go:embed") {
				return nil, errors.New("embedded files are outside the single-file recipe")
			}
		}
	}

	goBin, err := exec.LookPath("go")
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "forma-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	// The local toolchain and source are the only inputs. Keep the scratch
	// workspace, module cache and build cache private to this invocation.
	recipe := Recipe{Schema: "forma.recipe/v1", SourceSHA256: SHA256(source),
		GOOS: "linux", GOARCH: "amd64", GOAMD64: "v1",
		BuildFlags: []string{"-trimpath", "-buildvcs=false", "-ldflags=-buildid="}}
	goTool := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, goBin, args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"GOOS=" + recipe.GOOS, "GOARCH=" + recipe.GOARCH, "GOAMD64=" + recipe.GOAMD64, "CGO_ENABLED=0",
			"HOME=" + dir, "TMPDIR=" + dir, "GOPATH=" + filepath.Join(dir, "gopath"),
			"GOCACHE=" + filepath.Join(dir, "cache"), "GOTOOLCHAIN=local", "GOENV=off",
			"GO111MODULE=off", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off",
		}
		raw, err := cmd.Output()
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return nil, fmt.Errorf("go %s: %w: %s", args[0], err, bytes.TrimSpace(exit.Stderr))
			}
			return nil, err
		}
		return raw, nil
	}
	version, err := goTool("env", "GOVERSION")
	if err != nil {
		return nil, err
	}
	recipe.GoVersion = strings.TrimSpace(string(version))
	if recipe.GoVersion == "" {
		return nil, errors.New("missing local Go version")
	}
	raw, err := json.Marshal(recipe)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if build && !bytes.Equal(raw, expected) {
		return nil, errors.New("recipe differs from the plan for this source and local toolchain")
	}
	if len(f.Imports) > 0 {
		std, err := goTool("list", "std")
		if err != nil {
			return nil, err
		}
		allowed := make(map[string]bool)
		for _, name := range strings.Fields(string(std)) {
			allowed[name] = true
		}
		for _, imp := range f.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !allowed[name] {
				return nil, fmt.Errorf("only standard library imports are allowed, got %s", imp.Path.Value)
			}
		}
	}
	if !build {
		return raw, nil
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), source, 0600); err != nil {
		return nil, err
	}
	args := append([]string{"build"}, recipe.BuildFlags...)
	if _, err := goTool(append(args, "-o", "artifact", "main.go")...); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "artifact"))
}
