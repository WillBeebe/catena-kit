# Catena Kit

**Composable Go 1.26 verification, resumable transfer, claim-memory, and operator-console modules for the Catena ecosystem.**

`catena-kit` consolidates the core Go verification and operational primitives of the Catena ecosystem into four independently versioned Go modules (`go.mod` per module, no root `go.mod`). Stdlib-only modules and packages remain strictly isolated from external dependencies so downstream callers never pull unnecessary transitive packages.

## Modules

| Module | Import Path | Binaries | External Dependencies | Key Wire Schemas |
| --- | --- | --- | --- | --- |
| [`speculum/`](speculum/README.md) | `github.com/WillBeebe/catena-kit/speculum` | `speculum`, `testis`, `tessera`, `forma` | `github.com/WillBeebe/nexum/v3` | `agent-report/v1`, `speculum/{private-key,public-key,attestation,attestation-envelope,comparison-report}/v1`, `speculum/nexum-handoff-receipt/v1`, `testis/request/v1/`, `testis/v1/`, `tessera/pair/v1`, `forma.recipe/v1` |
| [`speculum/examples/handoff/`](speculum/examples/handoff/README.md) | `github.com/WillBeebe/catena-kit/speculum/examples/handoff` | `handoff` | `github.com/WillBeebe/nexum/v3` | `speculum/nexum-handoff-receipt/v1` |
| [`portus/`](portus/README.md) | `github.com/WillBeebe/catena-kit/portus` | `portus` | **0 external deps** in root `portus` & `cmd/portus`; `nexum/v3` in `portus/grant`; `comlink` in `portus/comlinkxfer` | `agent-report/v1`, `portus/grant/v2` (Ed25519 `SignDomain`), `portus/v2-binary` (`CLKD\x02`), `portus/v1-range` |
| [`vestigium/`](vestigium/README.md) | `github.com/WillBeebe/catena-kit/vestigium` | `vestigium` | **0 external deps** (Go stdlib only) | `vestigium/v1`, `agent-report/v1` |
| [`legatus/`](legatus/README.md) | `github.com/WillBeebe/catena-kit/legatus` | `legatus` | **0 external deps** (Go stdlib only) | `agent-report/v1`, `nexum/event/v1` (stdlib verifier) |

### 1. `speculum` — Merged Reproduction Suite (`speculum`, `testis`, `tessera`, `forma`)

`catena-kit/speculum` consolidates four companion build-reproduction libraries and CLIs into one module while preserving all wire schemas verbatim:

- **`speculum` (`./cmd/speculum`)**: Signed Nexum v3 Ed25519 artifact attestations and two-builder reproduction comparison distinguishing `reproduced` (exit `0`), `signed_mismatch` (exit `2`, with exact first differing byte offset), and `unverifiable` (exit `1`).
- **`speculum/testis` (`./cmd/testis`)**: Offline owner/witness reproduction challenge requests, reply verification, replay rejection, and verdict comparison.
- **`speculum/tessera` (`./cmd/tessera`)**: Role-bound owner/witness identity key generation, pairing (`tessera/pair/v1`), and rotation.
- **`speculum/forma` (`./cmd/forma`)**: Deterministic single-file Go standard-library recipe planning (`forma.recipe/v1`) and Linux/amd64 builds (never executes built output).
- **`speculum/examples/handoff`**: Separate submodule verifying exported Nexum `TaskHandoff` proofs against local artifact files.

### 2. `portus` — Portus v2 Resumable Delivery, Grants, and Comlink Transport

`catena-kit/portus` provides integrity-pinned, resumable artifact delivery with strict stdlib isolation at the root:

- **Root `portus` & `./cmd/portus` (stdlib-only, zero external dependencies)**: Core `Transfer` with Portus v1.1 post-link crash recovery (`Result.AlreadyPublished`, `O_NOFOLLOW|O_NONBLOCK` destination verification, `Nlink==2` / `Nlink==1` non-blocking `flock` stale-`.part` recovery) plus absorbed `portusfetch` hardening (`EnsurePrivateDirNoSymlink`, `EnsureRelSubdirNoSymlink`, `ValidateDestFilePath`, `ReadVerifiedRegularFile`, `IsStrictLowerHex64`, `DigestEqual`, `CanonicalizeDarwinAlias`, `Receive`, `ReceiveRange`).
- **`portus/grant`**: Ed25519 generation-bound `SignedGrant` (`Peer`, `SwarmID`, `TaskName`, `Slot`, `LeaseGeneration`, `FenceToken`, `SHA256`, `Size`, `ExpiresAt`) and durable `0600` atomic `GrantStore` with persisted generation watermarks and fence revocations.
- **`portus/comlinkxfer`**: Resumable artifact transport over authenticated E2EE Comlink `handset.Phone` calls (no SSH transport), supporting `portus/v2-binary` over Comlink's `CLKD\x02` binary data channel (`BinaryCall`, zero base64 inflation) with seamless mid-transfer fallback to `portus/v1-range` sharing `SignedGrant` and `.portus-<hash>.part` staging.

### 3. `vestigium` — Hardened Evidence-Backed Claim Graph

`catena-kit/vestigium` (`./cmd/vestigium`) is a zero-dependency Go library and CLI managing versioned claim DAGs (`vestigium/v1`) with cross-process `flock` atomic persistence, `os.OpenRoot` + `O_NOFOLLOW|O_NONBLOCK` + byte-size caps, strict JSON decoding, transitive stale invalidation, and upstream-first revalidation queues.

### 4. `legatus` — Offline Local Operator Console

`catena-kit/legatus` (`./cmd/legatus`) is a zero-dependency Go library and CLI that validates `agent-report/v1` files, verifies embedded signed `nexum/event/v1` Ed25519 chains and action-expiry / digest pins using pure stdlib, and renders a single-file offline HTML dashboard with strict hash-pinned CSP and contextual `html/template` escaping.

## Quickstart & Verification

Requires Go 1.26+. All targets run with `GOWORK=off` to verify each module's exact `go.mod` boundary:

```sh
# Run race-enabled tests across all 4 modules (+ speculum/examples/handoff)
make test

# Run go vet across all 4 modules (+ speculum/examples/handoff)
make vet

# Verify zero non-stdlib imports for portus root, vestigium, and legatus
make deps-check

# Check gofmt formatting across all modules
make fmt-check

# Run offline agent-report/v1 demos for all 8 CLIs (speculum, testis, tessera,
# forma, handoff, portus, vestigium, legatus)
make demo

# Run all verification gates (fmt-check, vet, deps-check, test)
make check
```

## Five-Project Conformance Drill

The rescued five-project fault-injection and recovery conformance harness lives in `WillBeebe/catena` (`conformance/cooperate.py`). With sibling checkouts of `catena` and `catena-kit` (and optionally archived `casus`):

```sh
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

GOWORK=off go -C catena-kit/speculum build -o "$out/" ./cmd/tessera ./cmd/forma ./cmd/testis
GOWORK=off go -C catena-kit/portus build -o "$out/portus" ./cmd/portus
GOWORK=off go -C catena-kit/legatus build -o "$out/legatus" ./cmd/legatus

python3 catena/conformance/cooperate.py \
  --bin-dir "$out" \
  --builtin-check \
  --source catena-kit/speculum/forma/examples/digest/main.go \
  --reports "$out/reports"

"$out/legatus" render -strict -dir "$out/reports" -out "$out/dashboard.html"
```

To verify drop-in interoperability against the archived `casus` checker binary, build `casus/cmd/casus` into `"$out/casus"` and omit `--builtin-check`.

## Consolidated Standalone Repositories

The standalone `WillBeebe/forma` and `WillBeebe/tessera` packages are absorbed into `catena-kit/speculum`, and `WillBeebe/casus`'s conformance harness is maintained in `WillBeebe/catena/conformance`. All original wire schemas remain backward-compatible verbatim.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
