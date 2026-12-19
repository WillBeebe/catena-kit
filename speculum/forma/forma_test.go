package forma_test

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"testing"

	"github.com/WillBeebe/catena-kit/speculum/forma"
)

func TestReproduce(t *testing.T) {
	if testing.Short() {
		t.Skip("two cold local builds")
	}
	source := forma.DigestSource()
	recipe, err := forma.Plan(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	first, err := forma.Build(t.Context(), source, recipe)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := elf.NewFile(bytes.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	defer binary.Close()
	if binary.Machine != elf.EM_X86_64 || binary.Type != elf.ET_EXEC {
		t.Fatalf("unexpected artifact: %+v", binary.FileHeader)
	}
	t.Setenv("GOFLAGS", "-ldflags=-buildid=unexpected -tags=unexpected")
	t.Setenv("GOARCH", "arm64")
	t.Setenv("GOOS", "darwin")
	t.Setenv("GOAMD64", "v3")
	t.Setenv("GOWORK", "/does-not-exist")
	t.Setenv("GOTOOLCHAIN", "go1.0.0")
	t.Setenv("CGO_ENABLED", "1")
	second, err := forma.Build(t.Context(), source, recipe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("artifact differs across builds: %s vs %s", forma.SHA256(first), forma.SHA256(second))
	}
}

func TestRecipeBinding(t *testing.T) {
	source := []byte("package main\nfunc main() {}\n")
	recipe, err := forma.Plan(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	var decoded forma.Recipe
	if err := json.Unmarshal(recipe, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Schema != "forma.recipe/v1" || decoded.SourceSHA256 != forma.SHA256(source) ||
		decoded.GOOS != "linux" || decoded.GOARCH != "amd64" || decoded.GOAMD64 != "v1" ||
		decoded.CGOEnabled || decoded.GoVersion == "" {
		t.Fatalf("unexpected recipe: %s", recipe)
	}
	for name, candidate := range map[string][]byte{
		"empty":      nil,
		"whitespace": bytes.TrimSpace(recipe),
		"target":     bytes.ReplaceAll(recipe, []byte("amd64"), []byte("arm64")),
		"compiler":   bytes.ReplaceAll(recipe, []byte(decoded.GoVersion), []byte("go1.0")),
		"flags":      bytes.ReplaceAll(recipe, []byte("-trimpath"), []byte("-race")),
		"duplicate":  append(bytes.Clone(recipe), recipe...),
	} {
		if _, err := forma.Build(t.Context(), source, candidate); err == nil {
			t.Errorf("accepted %s recipe", name)
		}
	}
	altered := append(bytes.Clone(source), []byte("// revised\n")...)
	if _, err := forma.Build(t.Context(), altered, recipe); err == nil {
		t.Fatal("accepted different input")
	}
}

func TestSourceValidation(t *testing.T) {
	for _, src := range []string{
		"package library",
		"package main\nfunc x( {",
		"package main\nimport _ \"example.com/nonlocal\"",
		"package main\nimport _ \"../other\"",
		"package main\nimport \"C\"",
		"package main\nimport _ \"embed\"\n//go:embed *\nvar blob []byte",
	} {
		if _, err := forma.Plan(t.Context(), []byte(src)); err == nil {
			t.Errorf("accepted %q", src)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := forma.Plan(ctx, forma.DigestSource()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
