# Vestigium

**Know which conclusions went stale.**
Keep a graph of claims and their evidence. When evidence changes or expires, mark the dependents stale and queue the rechecks upstream first.

Evidence-backed agent memory library and CLI (`github.com/WillBeebe/catena-kit/vestigium`), written in Go 1.26 using only the Go standard library (zero external dependencies).

`vestigium` persists a versioned JSON directed acyclic graph (`vestigium/v1`) of claims backed by SHA-256 evidence digests, authorship metadata, explicit dependencies, confidence scores in `[0, 1]`, and explicit UTC expiry timestamps. Whenever an upstream claim changes or expires at an explicit evaluation timestamp, `vestigium` transitively marks downstream dependents stale and computes a deterministic, topologically sorted revalidation queue.

## Features

- **Versioned atomic persistence (`vestigium/v1`)**: `Save` and `Update` serialize concurrent writers across goroutines and local processes using an in-process mutex paired with cross-process advisory file locking (`flock` on Unix, exclusive lockfile fallback on other platforms), write to a temporary file in the target directory, fsync, close, and atomically rename into place.
- **Hardened file I/O**: `Load` / `LoadWithLimit` and `DigestFile` / `DigestFileWithLimit` confine opens via `os.OpenRoot`, enforce `Lstat` + `O_NOFOLLOW` + `O_NONBLOCK` + `os.SameFile` identity verification, and enforce explicit byte-size caps (`DefaultMaxGraphBytes` = 10 MiB, `DefaultMaxEvidenceBytes` = 64 MiB) so symlinks, FIFOs/directories, TOCTOU swaps, and oversized files fail closed. `Save` and `Update` also refuse symlink destinations and symlink lock files.
- **Strict graph integrity**: `Load` strictly decodes (`DisallowUnknownFields`, single JSON document, valid UTF-8, no duplicate/non-canonical keys) and rejects self-dependencies, multi-hop cycles (on `Add`, `Revise`, and `Load`), missing dependency references, duplicate dependencies, invalid SHA-256 digests, out-of-range/NaN/Inf confidences, empty authors, and zero timestamps.
- **Deterministic explicit-time evaluation**: `RevalidationQueue(now)`, `StaleAt(now)`, `Provenance(id, now)`, and `SummaryAt(now)` require an explicit `time.Time` so expiry checks (`now >= expiry`) are reproducible across runs and tests.
- **Transitive invalidation & snapshot verification**: Each claim snapshots its direct dependencies' `(revision, evidence_sha256)`. Revising an upstream claim bumps its revision and transitively marks downstream dependents stale; reopening also detects silent snapshot mismatches.
- **Sorted revalidation queue**: Stale claims are ordered upstream-first by `(topological_depth asc, expiry asc, claim_id asc)` so every stale dependency is scheduled ahead of its dependents.

## Automatic rechecks with Nectere

Run [Nectere's recheck command](https://github.com/WillBeebe/nectere/blob/main/docs/VESTIGIUM.md) against the graph you already use. The operator's bindings file chooses which pipelines can run and which node supplies each claim's evidence.

```sh
dag-ctl recheck --graph memory.json --bindings bindings.json --plan
dag-ctl recheck --graph memory.json --bindings bindings.json --watch
```

The watcher checks for revisions and expiry. It verifies accepted Nexum handoffs before refreshing the affected claims. Leave manually maintained sources unbound and use `vestigium revise` when their evidence changes.

Use `vestigium.Update(path, func(g *vestigium.Graph) error { ... })` for read-modify-write operations shared with the CLI or watcher. It opens the latest graph under a cross-process writer lock (`flock` on Unix), starts an empty graph if the file is absent, and commits only when the callback succeeds and validation passes. Keep the callback short. Do external work before entering it, compare your input revisions inside it, and avoid calling `Save` or another `Update` for the same path from the callback. `Save` alone replaces the entire graph under the writer lock, including changes made since an earlier `Load`.

## Quickstart & CLI Commands

### 1. Offline Demo (Legatus `agent-report/v1` format)

Runs completely offline with no flags in a temporary directory, persists and reopens a graph, revises an upstream claim (`src-api-spec`), and proves transitive invalidation of two dependents (`svc-auth-policy` and `deploy-readiness`) while leaving an unrelated claim (`ops-budget-cap`) fresh:

```bash
go run ./cmd/vestigium demo
```

Stdout is a single JSON object matching `agent-report/v1`:

```json
{"schema":"agent-report/v1","project":"vestigium","status":"ok","summary":"...","result":{...}}
```

### 2. Managing Your Own Graph File

Add claims to a local JSON file (created automatically on first `add`), inspect provenance, revise an upstream claim, and query the sorted revalidation queue at explicit timestamps:

```bash
# Add an upstream root claim (you can also pass -evidence-file /path/to/file instead of -sha256)
go run ./cmd/vestigium add \
  -file ./memory.json \
  -id api-spec \
  -statement "Admin API requires bearer JWT" \
  -sha256 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824 \
  -author spec-agent \
  -confidence 0.96 \
  -expiry 2026-12-14T12:00:00Z \
  -at 2026-12-13T12:00:00Z

# Add a direct dependent and a transitive dependent
go run ./cmd/vestigium add \
  -file ./memory.json \
  -id auth-policy \
  -statement "Gateway RBAC derived from api-spec" \
  -sha256 486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7 \
  -author policy-agent \
  -deps api-spec \
  -confidence 0.92 \
  -expiry 2026-12-14T18:00:00Z \
  -at 2026-12-13T12:00:00Z

go run ./cmd/vestigium add \
  -file ./memory.json \
  -id deploy-gate \
  -statement "Release checklist verified against auth-policy" \
  -sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 \
  -author release-agent \
  -deps auth-policy \
  -confidence 0.90 \
  -expiry 2026-12-14T18:00:00Z \
  -at 2026-12-13T12:00:00Z

# Inspect full upstream provenance of deploy-gate at an explicit time
go run ./cmd/vestigium provenance -file ./memory.json -id deploy-gate -at 2026-12-13T12:05:00Z

# Revise the upstream claim -> transitively invalidates auth-policy and deploy-gate
go run ./cmd/vestigium revise \
  -file ./memory.json \
  -id api-spec \
  -statement "Admin API now requires mTLS" \
  -sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  -at 2026-12-13T12:30:00Z

# Query stale claims and the topologically sorted revalidation queue
go run ./cmd/vestigium stale -file ./memory.json -at 2026-12-13T12:30:00Z

# List all claims evaluated at a later time (e.g., after expiry)
go run ./cmd/vestigium list -file ./memory.json -at 2026-12-14T13:00:00Z
```

Exit codes:
- `0`: success
- `1`: validation, domain (cycle, missing reference, duplicate claim), or file I/O error
- `2`: CLI usage or flag parsing error

## Running Verification

```bash
gofmt -l .
go vet ./...
go test -race ./...
go list -deps ./...
go run ./cmd/vestigium demo
```

## Library Usage

```go
g := vestigium.New()
_, err := g.Add(vestigium.ClaimInput{
    ID:             "root-claim",
    EvidenceSHA256: vestigium.DigestString("evidence payload"),
    Author:         "research-agent",
    Confidence:     0.95,
    Expiry:         expiryTime,
}, now)
// Persist atomically and reopen:
_ = vestigium.Save("memory.json", g)
reopened, _ := vestigium.Load("memory.json")
queue, _ := reopened.RevalidationQueue(evalTime)
```

## Current Limits

- **No cryptographic signatures embedded inside claims yet**: `author` is a validated string label and `evidence_sha256` is a content digest, not a self-contained Ed25519 signature inside the `vestigium/v1` schema. Anyone with write access to the JSON file can rewrite claims and snapshots consistently (verify signed Nexum handoffs separately, as Nectere's `dag-ctl recheck` does).
- **No evidence blob storage**: `vestigium` records SHA-256 digests and optionally hashes local regular files (`-evidence-file`, bounded by `DefaultMaxEvidenceBytes`), but does not store or content-address the underlying evidence artifacts itself.
- **Advisory lock-serialized local file model**: `Save` and `Update` serialize concurrent local writers using an in-process mutex plus cross-process advisory file locking (`flock` on Unix, exclusive lockfile fallback on other platforms) and atomic rename. Detached optimistic concurrency tokens (compare-and-swap across separate `Load` and `Save` calls) are not implemented; use `Update` for shared read-modify-write workflows rather than detached `Load` + `Save`.
- **In-memory full-graph serialization**: The entire graph is loaded into memory (capped at `DefaultMaxGraphBytes` by default) and rewritten on `Save`, which fits hundreds to low thousands of agent memory claims rather than multi-gigabyte knowledge graphs.
- **No claim deletion or soft-archival**: Claims can be added and revised/revalidated, but tombstoning or garbage-collecting obsolete claims is deferred to a future milestone.
- **No confidence decay curves**: Staleness is binary (`expired` at `now >= expiry` or `upstream_*` invalidation); continuous confidence attenuation across hops is not modeled yet.

## Integration Status & Roadmap (Nexum / Comlink / Nectere)

**Implemented today:**

- **Nectere (`dag-ctl recheck`)**: Nectere reads `vestigium` graphs via `vestigium.Update` and `RevalidationQueue`, projects accepted Nexum handoffs into `vestigium.json` claims with explicit TTLs and dependency pins, and runs `--plan` / `--watch` rechecks when upstream claims are revised or expire (see [Nectere's Vestigium guide](https://github.com/WillBeebe/nectere/blob/main/docs/VESTIGIUM.md)).
- **Legatus (`agent-report/v1`)**: `cmd/vestigium demo` emits a single `agent-report/v1` report compatible with Legatus and Nexum release gates.

**Planned future work:**

- **Nexum (`github.com/WillBeebe/nexum/v3`) native claim attestations**: Embed verifiable Ed25519 authorship and independent witness signatures directly in `vestigium` claim entries rather than relying solely on external handoff records.
- **Nectere Blackboard backing**: Back typed Nectere Blackboard entries (`finding`, `contract`, `hazard`) directly with a `vestigium` DAG across parent and child swarms.
- **Comlink replication**: Replicate signed claim deltas and invalidation notices across federated Comlink hosts so remote workers receive deterministic staleness propagation without sharing a single local JSON file.

## Ecosystem

Run `go run ./cmd/vestigium demo` to print an example report for [Legatus](../legatus).

The [Catena ecosystem roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements with [Nexum](https://github.com/WillBeebe/nexum), encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).
