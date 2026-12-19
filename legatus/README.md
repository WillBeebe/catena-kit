# Legatus

**Every report on one local page.**
Collect `agent-report/v1` files from across the ecosystem and render one offline HTML page with provenance, optional signed `nexum/event/v1` chain verification, and action-expiry inspection.

**Legatus** (`github.com/WillBeebe/catena-kit/legatus`) is a standalone Go 1.26 library and CLI that provides an offline local operator console for the WillBeebe Catena agent ecosystem using only the Go standard library (zero external dependencies).

It ingests one or more JSON reports conforming to the shared `agent-report/v1` schema, records input provenance (source paths, SHA-256 digests, byte sizes, ingestion timestamps), detects exact and conflicting duplicate reports, isolates malformed or invalid inputs without hiding healthy reports, optionally verifies embedded signed `nexum/event/v1` event chains and evaluates action-expiry / inspection-vs-approval digest pins, and renders a single-file, light, responsive, accessible HTML dashboard using Go's `html/template`.

## Design & Security Guarantees

- **Zero external dependencies**: Pure Go standard library only; works completely offline.
- **Zero network calls & zero external assets**: Generated dashboards embed all CSS and local filter JS inline with no external fonts, scripts, stylesheets, or images.
- **Contextual `html/template` escaping**: Zero `template.HTML`, `template.JS`, `template.CSS`, `template.URL`, or raw HTML interpolation anywhere in the codebase.
- **Strict Content-Security-Policy**: Emits `<meta http-equiv="Content-Security-Policy">` with `default-src 'none'`, `base-uri 'none'`, `form-action 'none'`, and exact SHA-256 hashes computed over the static `<style>` and `<script>` blocks (verified to contain zero template expressions).
- **Safe local filtering**: The embedded client-side filter operates exclusively via `data-*` attributes, `hidden`, `aria-pressed`, and `textContent` (zero `innerHTML`, `outerHTML`, `eval`, or `document.write`). All reports, provenance metadata, and expandable `<details>` evidence panels remain accessible even with JavaScript disabled.
- **Stdlib-only `nexum/event/v1` chain & action-expiry inspection**: Parses optional signed `nexum/event/v1` event chains (`result.event_chain` or `nexum/event/v1`-typed `result.events`), verifies Ed25519 signatures, X25519 identity validity, sequential `seq` numbers, `genesis`/`prev_digest` hash chaining, optional author pins, and optional `expected_head` pins; evaluates optional action-expiry timestamps/heights and `inspected_digest` vs `approved_digest` pins deterministically against an explicit clock.
- **Defensive ingestion & file isolation**:
  - Scans directories using Go's `os.OpenRoot` confinement and `Lstat` + `O_NOFOLLOW`/`O_NONBLOCK` + `fstat` verification, accepting regular files only and rejecting symlinks, FIFOs, sockets, and devices without opening them or leaking target excerpts.
  - Enforces a default 10 MiB per-input size guard, strict UTF-8 & surrogate validation, recursive duplicate JSON object key rejection (including case-variant top-level envelope keys), maximum JSON nesting depth (default 32), trailing-token rejection, and bounded formatted JSON evidence with automatic compact fallback (skipped entirely during `validate`).
  - Rejects aliases between `-out`, `-self-report`, `-dir`, and collected inputs (as well as symlink/directory output targets) before writing anything, and writes output files atomically with restrictive owner-only `0600` permissions.

## Shared Report Schema (`agent-report/v1`)

Every report file ingested (and emitted by `legatus demo` or `-self-report`) conforms to:

```json
{
  "schema": "agent-report/v1",
  "project": "legatus",
  "status": "ok",
  "summary": "Human-readable sentence describing the outcome.",
  "result": {
    "key": "arbitrary JSON object with structured evidence"
  }
}
```

Optional `result` metadata inspected automatically when present:
- `result.event_chain` (an array of `nexum/event/v1` envelopes or `{schema?, pin_author_id?, expected_head?, events|envelopes}`) or `result.events` (when containing `nexum/event/v1` envelopes).
- `result.action_expiry` (object or array), `result.action_expiries` (array), `result.actions` (entries carrying expiry/pin fields), top-level `result.expires_at` / `expires_at_unix_ms` / `expires_at_height`, or signed `nexum/event/v1` event `attrs`/`metrics` (`expires_at`, `action_expires_at`, `expires_at_unix_ms`, `ttl_ms`, `expires_at_height`, `current_height`, `inspected_digest`, `approved_digest`).

## Working Commands

### 1. Offline Self-Demo (emits one `agent-report/v1` JSON object to stdout)

```bash
go run ./cmd/legatus demo
```

### 2. Render a Standalone HTML Dashboard

```bash
go run ./cmd/legatus render -out /tmp/legatus-dashboard.html fixtures/*.json
```

With directory scan, custom title, explicit action-expiry evaluation clock (`-at`), and self-report:

```bash
go run ./cmd/legatus render \
  -out /tmp/legatus-dashboard.html \
  -dir fixtures \
  -title "Ecosystem Local Snapshot" \
  -dedupe keep \
  -at 2026-12-18T12:00:00Z \
  -self-report /tmp/legatus-self-report.json
```

Strict mode for Nexum release gates (fails non-zero without writing HTML if any input is invalid):

```bash
go run ./cmd/legatus render -strict -title 'Nexum release checks' -out index.html fixtures/01-nexum-ok.json
```

### 3. Validate Reports from the CLI

```bash
go run ./cmd/legatus validate fixtures/01-nexum-ok.json
go run ./cmd/legatus validate -format text -no-duplicates -strict-events -at 2026-12-18T12:00:00Z fixtures/*.json
```

### 4. Run Tests and Static Checks

```bash
go test -race ./...
go vet ./...
go list -deps ./...
```

## Library Usage

```go
package main

import (
	"log"

	"github.com/WillBeebe/catena-kit/legatus"
)

func main() {
	files, err := legatus.CollectDirJSONFiles("fixtures")
	if err != nil {
		log.Fatal(err)
	}
	data := legatus.IngestFiles(files, legatus.Options{
		Title:  "My Local Operator Console",
		Dedupe: legatus.DedupeKeep,
	})
	if _, err := legatus.RenderHTMLFile("/tmp/dashboard.html", data); err != nil {
		log.Fatal(err)
	}
}
```

## Current Limits

- **Read-only static renderer**: Dashboards are generated on demand to static HTML files; there is no background daemon, HTTP server, WebSocket feed, or live reload.
- **Event-chain verification is advisory inspection, not authorization**: Legatus verifies embedded `nexum/event/v1` Ed25519 signatures, hash links, author pins, head pins, and action expiries using pure stdlib cryptography, but a Legatus dashboard never authorizes actions or replaces full Nexum handoff/Accord verification.
- **Single-document JSON files only**: Each file (or `-stdin`) is parsed as one `agent-report/v1` JSON object; JSON arrays and NDJSON streams are intentionally rejected as invalid inputs.
- **Fixed size guard**: Individual inputs larger than 10 MiB (`DefaultMaxInputBytes`) are rejected with `too_large` to prevent memory exhaustion on untrusted inputs.
- **Local client-side filtering only**: Filtering searches pre-indexed text attributes in the browser without external assets or network calls.

## Ecosystem

See [docs/demo.md](docs/demo.md) and [scripts/ecosystem-demo.sh](scripts/ecosystem-demo.sh) for running local ecosystem rollups, and the [Catena ecosystem roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) for cross-project integration milestones.
