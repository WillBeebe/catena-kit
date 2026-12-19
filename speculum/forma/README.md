# Forma

[Speculum](../README.md) · [Testis](../testis/README.md) · [Tessera](../tessera/README.md)

Forma (`github.com/WillBeebe/catena-kit/speculum/forma`) is an experiment in reproducible builds for independent operators. Each operator chooses a local Go source file. Forma checks that the source, target, Go version and build flags match a shared recipe before compiling. The recipe contains no executable instructions, machine paths or source code.

## Try it locally

Use Go 1.26 or later. The demo compiles the [example file digest utility](examples/digest/main.go) in a fresh directory and writes one `agent-report/v1` JSON report. It leaves the executable unrun and discards the build directory.

```sh
go run ../cmd/forma demo
```

## Share a recipe

From the `forma` directory, the first operator can write the recipe and compile a local copy.

```sh
out=$(mktemp -d)
go build -o "$out/forma" ../cmd/forma
"$out/forma" plan --source examples/digest/main.go --out "$out/recipe.json"
"$out/forma" build --source examples/digest/main.go --recipe "$out/recipe.json" --out "$out/digest"
```

The second operator independently reviews a local copy of the source, obtains the first operator's exact recipe bytes through an agreed channel and runs the same build command with fresh output paths. Both operators compare their reports. The `result` object includes `source_sha256`, `recipe_sha256` and `go_version`. Builds add `artifact_sha256` and `artifact_bytes`. All hashes are lowercase hex over the actual file bytes, including the recipe's final newline. Existing destinations are never overwritten. Publishing requires a filesystem that supports hard links.

To check the example's behavior on the current host, run `go run ./examples/digest examples/digest/main.go`. Its output should match the source digest from the plan.

## What a match establishes

Forma writes a single `main.go` into a private temporary directory. The recipe fixes Linux, amd64 v1, CGO off and the flags `-trimpath -buildvcs=false -ldflags=-buildid=`. Only standard library imports are supported. Builds use fresh caches, with modules, Go workspaces, automatic toolchain downloads, proxies and inherited Go settings disabled. A mismatch in even one recipe byte stops the build before compilation.

The operator controls the local Go executable on PATH and must trust the compiler, host and chosen source. The recipe records the Go version, without authenticating the toolchain binary. Forma does not run the built program or provide an operating system sandbox. Use separate operators and independently verified source and recipe digests when assessing reproducibility. Two builds on one host exercise this workflow but cannot establish independent control.

## Verify

```sh
go test -race ./...
go vet ./...
```

The full suite compiles the example twice with separate caches and compares the executable bytes. Use `go test -short ./...` to skip those two cold builds.

## Infrastructure for cooperation

Run these examples from the `forma` directory. See the [Testis reproduction guide](../testis/README.md) for the end-to-end workflow.
