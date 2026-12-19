# Speculum

**Two builders. One byte-identical answer.**
Compare two independently signed builds of the same source and recipe, and tell a real mismatch apart from evidence that cannot be verified.

`speculum` is a Go 1.26 library and CLI suite (`github.com/WillBeebe/catena-kit/speculum`) for creating and verifying **independent build reproduction reports**. Inside `catena-kit`, this module also consolidates the companion reproduction packages and commands:

- Root package [`github.com/WillBeebe/catena-kit/speculum`](.) and `cmd/speculum` — signed artifact attestations and two-builder reproduction comparison.
- [`testis`](testis/README.md) (`github.com/WillBeebe/catena-kit/speculum/testis`, `cmd/testis`) — offline owner/witness reproduction challenge requests and reply comparison.
- [`tessera`](tessera/README.md) (`github.com/WillBeebe/catena-kit/speculum/tessera`, `cmd/tessera`) — role-bound owner/witness identity pairing (`tessera/pair/v1`) and rotation.
- [`forma`](forma/README.md) (`github.com/WillBeebe/catena-kit/speculum/forma`, `cmd/forma`) — single-file Go standard-library recipe planning (`forma.recipe/v1`) and deterministic Linux/amd64 builds.
- [`examples/handoff`](examples/handoff/README.md) (`github.com/WillBeebe/catena-kit/speculum/examples/handoff`) — separate submodule verifying exported Nexum `TaskHandoff` proofs against local artifacts.

Two independent builders build the same source revision with the same build recipe, sign local artifact attestations using separate **Nexum v3** Ed25519 identities (`github.com/WillBeebe/nexum/v3/nex`), and a verifier compares both attestations—along with the actual local artifact files—against **separately pinned public keys**.

`speculum`, `testis`, `tessera`, and `examples/handoff` **never execute arbitrary commands, shell scripts, or build tools** (`os/exec` is not imported anywhere in those packages). `forma` strictly invokes the local `go` toolchain on an operator-chosen single-file Go `main` program after an exact byte match against its recipe, and never executes the compiled output.

All wire schema tags remain backward-compatible verbatim (`agent-report/v1`, `speculum/private-key/v1`, `speculum/public-key/v1`, `speculum/attestation/v1`, `speculum/attestation-envelope/v1`, `speculum/comparison-report/v1`, `testis/request/v1/`, `tessera/pair/v1`, `forma.recipe/v1`).

## Verdicts & Exit Codes

`speculum` strictly separates genuine build non-reproducibility from verification/input errors:

| Verdict | `agent-report/v1` `status` | CLI Exit Code | Meaning |
| --- | --- | --- | --- |
| `reproduced` | `ok` | `0` | Two distinct, separately pinned Ed25519 signers attested matching artifact digests for the same source revision and build recipe (and any supplied actual files match their attestations and are byte-for-byte identical). |
| `signed_mismatch` | `attention` | `2` | Two distinct, separately pinned Ed25519 signers produced **valid** attestations for the same source revision and build recipe (and any supplied per-side files match their own attestations), **yet the artifacts differ**. Reports both verified digests and exact `first_diff_offset` when both files are supplied. |
| `unverifiable` | `error` | `1` | Verification failed due to same signer (including shared Ed25519 key under different X25519 keys), wrong source revision or recipe digest, tampered envelope/proof, invalid signature, missing/malformed data, or a local file that does not match its signed attestation. |

## Quickstart (Offline)

Requires Go 1.26+. From the `catena-kit/speculum` directory:

```sh
# Offline zero-flag demos (each emits one Legatus agent-report/v1 JSON object on stdout)
go run ./cmd/speculum demo
go run ./cmd/testis demo
go run ./cmd/tessera demo
go run ./cmd/forma demo

# Build all four commands together
go build -o ./bin/ ./cmd/speculum ./cmd/testis ./cmd/tessera ./cmd/forma

# Run tests and static analysis
go test -race ./...
go vet ./...
```

`go run ./cmd/speculum demo` creates temporary identities, recipe, and artifact files in a temporary directory, verifies a positive reproduction, verifies a separate `signed_mismatch` (with byte diff offset), runs six negative `unverifiable` checks (`same_signer`, `wrong_source_revision`, `wrong_recipe_digest`, `tampered_attestation`, `missing_data`, `local_artifact_file_mismatch`), deletes its temporary directory, and prints one `agent-report/v1` JSON object to stdout.

## CLI Reference

Every non-`help` subcommand of `speculum` emits one `agent-report/v1` JSON object on stdout:

- `speculum demo` — offline end-to-end verification demonstration (no flags).
- `speculum keygen --out-private <priv.json> --out-public <pub.json> [--label <name>] [--force] [--pretty]` — generates a Nexum v3 identity (Ed25519 signing + X25519 encryption), writes the private key with mode `0600` and pinned public key with mode `0644`.
- `speculum digest --file <path> [--pretty]` — streams a local regular file and prints its SHA-256 digest and byte size.
- `speculum attest --key <priv.json> --artifact <file> --source-revision <rev> (--recipe-digest <sha256> | --recipe-file <path>) --out <att.json> [--artifact-name <name>] [--builder <label>] [--recipe-note <note>] [--force] [--pretty]` — hashes the local artifact file and signs a Nexum v3 `SignedPacket` (`PacketKindArtifact`).
- `speculum verify --attestation <att.json> --key <pub.json> [--artifact <file>] [--expect-source <rev>] [--expect-recipe-digest <sha256> | --expect-recipe-file <path>] [--pretty]` — verifies a single attestation against a pinned public key and optional local file/expectations.
- `speculum compare --attestation-a <a.json> --key-a <pub-a.json> --attestation-b <b.json> --key-b <pub-b.json> [--artifact-a <file-a> --artifact-b <file-b> | --artifact <file>] [--require-files] [--expect-source <rev>] [--expect-recipe-digest <sha256> | --expect-recipe-file <path>] [--out <report.json>] [--force] [--pretty]` — compares two independent attestations and optional actual artifact files. Passing `--out` writes the `agent-report/v1` JSON report to disk (ready for `legatus render`).

See [testis/README.md](testis/README.md), [tessera/README.md](tessera/README.md), and [forma/README.md](forma/README.md) for the companion command references.

## Realistic Reproducible Go Build Walkthrough

This walkthrough builds the real `cmd/speculum` Go binary twice using deterministic Go flags (`CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-ldflags="-buildid="`), attests each build with an independent Ed25519 identity, verifies byte-for-byte reproduction, and then demonstrates a genuine `signed_mismatch` vs an `unverifiable` tamper check. All generated artifacts stay in a temporary directory outside the source tree.

```sh
WORK="$(mktemp -d /tmp/speculum-walkthrough.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# 1. Generate two separate builder identities (keys pinned out-of-band)
go run ./cmd/speculum keygen \
  --out-private "$WORK/builder-a.private.json" \
  --out-public  "$WORK/builder-a.public.json" \
  --label builder-a

go run ./cmd/speculum keygen \
  --out-private "$WORK/builder-b.private.json" \
  --out-public  "$WORK/builder-b.public.json" \
  --label builder-b

# 2. Record the canonical build recipe (speculum hashes it, never executes it)
cat <<'EOF' > "$WORK/recipe.txt"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" ./cmd/speculum
EOF

# 3. Perform two independent reproducible Go builds into separate output paths
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" \
  -o "$WORK/speculum-a" ./cmd/speculum

CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" \
  -o "$WORK/speculum-b" ./cmd/speculum

# 4. Each builder attests its own local binary for the same source revision & recipe
SRC_REV="release:speculum-v0.1.0-rc1"

go run ./cmd/speculum attest \
  --key "$WORK/builder-a.private.json" \
  --artifact "$WORK/speculum-a" \
  --artifact-name speculum \
  --source-revision "$SRC_REV" \
  --recipe-file "$WORK/recipe.txt" \
  --recipe-note "CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags=-buildid=" \
  --out "$WORK/attest-a.json"

go run ./cmd/speculum attest \
  --key "$WORK/builder-b.private.json" \
  --artifact "$WORK/speculum-b" \
  --artifact-name speculum \
  --source-revision "$SRC_REV" \
  --recipe-file "$WORK/recipe.txt" \
  --recipe-note "CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags=-buildid=" \
  --out "$WORK/attest-b.json"

# 5. Verifier compares both attestations AND actual binaries using pinned public keys
#    Expects exit 0, status "ok", verdict "reproduced", files_compared: true
go run ./cmd/speculum compare \
  --attestation-a "$WORK/attest-a.json" --key-a "$WORK/builder-a.public.json" \
  --attestation-b "$WORK/attest-b.json" --key-b "$WORK/builder-b.public.json" \
  --artifact-a "$WORK/speculum-a"       --artifact-b "$WORK/speculum-b" \
  --require-files \
  --expect-source "$SRC_REV" \
  --expect-recipe-file "$WORK/recipe.txt" \
  --out "$WORK/repro-report.json" \
  --pretty

# 6. Simulate a genuine non-reproducible build -> exit 2, status "attention", verdict "signed_mismatch"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=nonrepro/1" \
  -o "$WORK/speculum-b-divergent" ./cmd/speculum

go run ./cmd/speculum attest \
  --key "$WORK/builder-b.private.json" \
  --artifact "$WORK/speculum-b-divergent" \
  --artifact-name speculum \
  --source-revision "$SRC_REV" \
  --recipe-file "$WORK/recipe.txt" \
  --out "$WORK/attest-b-divergent.json"

go run ./cmd/speculum compare \
  --attestation-a "$WORK/attest-a.json"           --key-a "$WORK/builder-a.public.json" \
  --attestation-b "$WORK/attest-b-divergent.json" --key-b "$WORK/builder-b.public.json" \
  --artifact-a "$WORK/speculum-a"                 --artifact-b "$WORK/speculum-b-divergent" \
  --require-files \
  --pretty || echo "compare exited with code $? (2 = signed_mismatch)"

# 7. Same-signer check -> exit 1, status "error", verdict "unverifiable" (same_signer)
go run ./cmd/speculum compare \
  --attestation-a "$WORK/attest-a.json" --key-a "$WORK/builder-a.public.json" \
  --attestation-b "$WORK/attest-a.json" --key-b "$WORK/builder-a.public.json" \
  --pretty || echo "compare exited with code $? (1 = unverifiable)"
```

## Library Usage

```go
import (
    "github.com/WillBeebe/catena-kit/speculum"
    "github.com/WillBeebe/catena-kit/speculum/forma"
    "github.com/WillBeebe/catena-kit/speculum/tessera"
    "github.com/WillBeebe/catena-kit/speculum/testis"
)
```

```go
privA, pubA, err := speculum.GenerateKeyPair("builder-a", time.Now().UTC())
// ...
envA, err := speculum.AttestFile(speculum.AttestOptions{
    Identity:       privA.Identity,
    ArtifactPath:   "/path/to/artifact-a",
    ArtifactName:   "my-binary",
    SourceRevision: "git:<commit-sha>",
    RecipeFile:     "/path/to/recipe.txt",
    BuilderLabel:   "builder-a",
})
// ...
report := speculum.Compare(speculum.CompareOptions{
    AttestationA:           &envA,
    KeyA:                   pubA.Public,
    AttestationB:           &envB,
    KeyB:                   pubB.Public,
    ArtifactPathA:          "/path/to/artifact-a",
    ArtifactPathB:          "/path/to/artifact-b",
    RequireFiles:           true,
    ExpectedSourceRevision: "git:<commit-sha>",
    ExpectedRecipeFile:     "/path/to/recipe.txt",
})
```

## Current Limits (Honest Scope)

- **Experimental software**: Not audited for production release-signing or high-assurance custody.
- **Local filesystem key storage**: Private keys are stored as `0600` JSON files on disk; there is no HSM, YubiKey, KMS, or encrypted passphrase protection yet.
- **Out-of-band key pinning**: Verifiers must obtain and pin `PublicKeyFile` records out-of-band. There is no key discovery, rotation chain, transparency log, or revocation check in this milestone.
- **Pairwise (2-builder) comparisons only**: `Compare` evaluates two builders (`A` and `B`). Multi-builder $k$-of-$n$ quorum policies are not implemented yet.
- **No build-environment isolation**: Because `speculum` never executes commands, it cannot prove that two builders actually ran on separate machines or clean toolchains—it proves cryptographic identity separation, recipe/source agreement, and byte equality of attested artifacts.
- **Single-file artifacts**: Attestations target one regular file at a time (directories and symlinks are rejected). Multi-file release bundles should be packaged into a deterministic archive before attesting.

## Verify a Nexum handoff

The [handoff example](examples/handoff/README.md) checks a signed Nexum result and the bytes of its local artifact. It runs in its own module (`github.com/WillBeebe/catena-kit/speculum/examples/handoff`).

```sh
cd examples/handoff
go run ./cmd/handoff demo
go test -race ./...
go vet ./...
```

## Ecosystem

Run `go run ./cmd/speculum demo` to print an example report for Legatus.

The [Nexum ecosystem roadmap](https://github.com/WillBeebe/nexum/blob/main/docs/ECOSYSTEM_ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink-client), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).
