# Speculum Nexum v3 TaskHandoff Integration (`examples/handoff`)

An independent Go 1.26 submodule (`github.com/WillBeebe/catena-kit/speculum/examples/handoff`) requiring `github.com/WillBeebe/nexum/v3` that verifies exported Nexum `TaskHandoff` JSON proofs against independently supplied pins and local artifact files, emitting Legatus-compatible `agent-report/v1` JSON receipts (`project: "speculum"`).

## Scope & Trust Boundary

This integration verifies **Nexum task proofs exported offline from the Comlink/Nectere ecosystem** (or generated locally using public Nexum v3 APIs). It performs **no network calls** and makes **no claim of live Comlink or Nectere exchange**.

Security invariants enforced on every verification:

1. **Separately supplied trust pins:** `--expected-task-id` and `--expected-result-hash` (`nex.Hash(result)`) are required inputs that must come from the caller's authenticated coordination channel. Pins are **never** derived from or read out of the untrusted `TaskHandoff` JSON bundle (unknown fields injected into the JSON are rejected).
2. **Bounded inputs & regular-file checks:** Both the JSON handoff file (default 4 MiB, hard cap 16 MiB) and the streamed local artifact file (default 64 MiB, hard cap 512 MiB) are size-bounded and must be regular files.
3. **Strict JSON decoding:** Empty inputs, non-object roots, unknown fields, and trailing JSON tokens or bytes after the root `nex.TaskHandoff` object are rejected.
4. **Cryptographic verification:** Calls `nex.VerifyTaskHandoff(handoff, expectedTaskID, expectedResultHash)` to verify task specification integrity, authority claim signature, attempt binding, signed protocol transcript, and derived `TaskResult` hash.
5. **Accepted outcome required:** Rejects cryptographically valid `incomplete` and `rejected` handoffs; only `accepted` (`nex.TaskAccepted`) succeeds.
6. **Exactly one chosen named slot:** Requires an explicit `--slot` name that matches **exactly one** `nex.TaskArtifact` binding in the verified `TaskResult` (rejects missing or duplicate slot bindings).
7. **Local artifact SHA-256 verification:** Streams the local artifact file through SHA-256 and compares it in constant time against the verified slot digest.
8. **Validated `agent-report/v1` output:** Emits a single `agent-report/v1` JSON envelope with `"project": "speculum"` (`"status": "ok"` on success, `"status": "error"` on verification failure).

## Quickstart: Runnable Local Demo

### 1. One-Command End-to-End Local Demo

Runs a real local Nexum v3 coordination lifecycle (`GoalStore`, `ProtocolStore`, `CoordinationStore`, separate Ed25519 planner/worker/witness identities, signed claim, signed protocol transcript, `Finalize`, `ExportHandoff`), verifies the exported `handoff.json` and local artifact offline using the separately recorded pins, and emits one `agent-report/v1` JSON receipt on stdout:

```bash
go run ./cmd/handoff demo
```

### 2. Two-Step Manual `sample` + `verify` Demo

Generate a real local `handoff.json` and local artifact file in a temporary directory and print the separately recorded coordinator pins:

```bash
TMPDIR=$(mktemp -d)
go run ./cmd/handoff sample --out-dir "$TMPDIR"
```

Example `sample` output (pins are intentionally excluded from `handoff.json`):

```json
{
  "provenance_scope": "offline_exported_proof",
  "handoff_path": "/tmp/.../handoff.json",
  "artifact_path": "/tmp/.../release-artifact.json",
  "slot": "release-artifact",
  "expected_task_id": "<64-hex-task-id>",
  "expected_result_hash": "<64-hex-result-hash>",
  "artifact_sha256": "<64-hex-artifact-sha256>",
  "note": "Pass expected_task_id and expected_result_hash separately to `handoff verify`; pins are intentionally excluded from handoff.json."
}
```

Verify the exported handoff and local artifact using the separately supplied pins:

```bash
go run ./cmd/handoff verify \
  --handoff "$TMPDIR/handoff.json" \
  --artifact "$TMPDIR/release-artifact.json" \
  --slot release-artifact \
  --expected-task-id "<64-hex-task-id>" \
  --expected-result-hash "<64-hex-result-hash>"
```

Try a negative check (mutating one byte of the local artifact causes exit code `1` and `reason_code: "artifact_digest_mismatch"`):

```bash
printf 'x' >> "$TMPDIR/release-artifact.json"
go run ./cmd/handoff verify \
  --handoff "$TMPDIR/handoff.json" \
  --artifact "$TMPDIR/release-artifact.json" \
  --slot release-artifact \
  --expected-task-id "<64-hex-task-id>" \
  --expected-result-hash "<64-hex-result-hash>"
```

## CLI Reference

```text
handoff verify --handoff <path> --artifact <path> --slot <name> \
               --expected-task-id <hex64> --expected-result-hash <hex64> \
               [--max-handoff-bytes <n>] [--max-artifact-bytes <n>] [--out <path>]

handoff demo   [--out <path>]
handoff sample --out-dir <dir>
handoff help
```

### Flags for `verify`

| Flag | Required | Description |
| --- | --- | --- |
| `--handoff` | Yes | Path to exported JSON `nex.TaskHandoff` file |
| `--artifact` | Yes | Path to local artifact file to hash and verify |
| `--slot` | Yes | Exact chosen named artifact slot in the verified `nex.TaskResult` |
| `--expected-task-id` | Yes | Separately supplied 64-char lowercase hex task ID pin |
| `--expected-result-hash` | Yes | Separately supplied 64-char lowercase hex `nex.Hash(result)` pin |
| `--max-handoff-bytes` | No | Max handoff JSON bytes (default `4194304`, hard cap `16777216`) |
| `--max-artifact-bytes` | No | Max local artifact bytes (default `67108864`, hard cap `536870912`) |
| `--out`, `-o` | No | Write `agent-report/v1` JSON to a file instead of stdout |

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Verification or command succeeded (`agent-report/v1` `"status": "ok"`) |
| `1` | Verification or runtime failure (`agent-report/v1` `"status": "error"` on `verify`) |
| `2` | CLI usage or missing-flag error (message printed to stderr) |

## Output Format (`agent-report/v1`)

`demo` and `verify` emit a single `agent-report/v1` JSON object compatible with Legatus:

```json
{
  "schema": "agent-report/v1",
  "project": "speculum",
  "status": "ok",
  "summary": "Verified offline Nexum v3 TaskHandoff (...)",
  "result": {
    "schema": "speculum/nexum-handoff-receipt/v1",
    "verified": true,
    "provenance_scope": "offline_exported_proof",
    "expected_task_id": "...",
    "expected_result_hash": "...",
    "chosen_slot": "release-artifact",
    "goal_id": "...",
    "task_id": "...",
    "protocol_id": "...",
    "worker_id": "...",
    "authority_id": "...",
    "outcome": "accepted",
    "slot_digest": "...",
    "artifact_sha256": "...",
    "artifact_size_bytes": 84,
    "artifact_digest_match": true,
    "limitations": [ ... ]
  }
}
```

## Limitations

- **Offline proof verification only:** Verifies exported JSON `nex.TaskHandoff` bundles and local artifact files; does not speak live Comlink or Nectere RPCs.
- **Out-of-band pin trust:** The verifier relies on the caller supplying authentic `--expected-task-id` and `--expected-result-hash` values obtained separately from a trusted coordinator or verified goal plan.
- **Nexum proof semantics:** As documented by `nex.VerifyTaskHandoff`, a standalone `TaskHandoff` proof does not establish current lease ownership, coordinator wall-clock time, or transitive validity of upstream tasks.

## Testing & Verification

```bash
gofmt -l .
go test -v ./...
go vet ./...
```
