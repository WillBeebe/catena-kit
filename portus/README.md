# Portus v2 (`github.com/WillBeebe/catena-kit/portus`)

Resumable, integrity-pinned artifact delivery with post-link crash recovery, Ed25519 generation-bound grants, and Comlink binary/range transport.

## Architecture

- **`github.com/WillBeebe/catena-kit/portus` (stdlib-only root package — zero external dependencies):**
  - Core `Transfer` with Portus v1.1 post-link crash recovery (`Result.AlreadyPublished`, `O_NOFOLLOW|O_NONBLOCK` destination verification, `Nlink==2 && SameFile(dest, part)` cleanup + re-stat `Nlink==1`, `Nlink==1` idempotent retry with non-blocking `flock` stale-`.part` cleanup, fail-closed checks).
  - Absorbed `portusfetch` hardening (`EnsurePrivateDirNoSymlink`, `EnsureRelSubdirNoSymlink`, `ValidateDestFilePath`, `ReadVerifiedRegularFile`, `IsStrictLowerHex64`, `DigestEqual`, `CanonicalizeDarwinAlias`, `FetchFunc`, `ReaderAt`, `RangeRequest`, `RangeResponse`, `RangeTransport`, `Receive`, `ReceiveRange`).
- **`./cmd/portus` (stdlib-only CLI):**
  - `portus demo` and `portus receive` emitting `agent-report/v1` JSON.
- **`github.com/WillBeebe/catena-kit/portus/grant`:**
  - Ed25519 `SignedGrant` via `github.com/WillBeebe/nexum/v3` bound to `Peer`, `SwarmID`, `TaskName`, `Slot`, `LeaseGeneration`, `FenceToken`, `SHA256`, `Size`, and `ExpiresAt`.
  - Durable `0600` atomic `GrantStore` (symlink-free `0700` dir, `O_EXCL|O_NOFOLLOW` temp write + `fsync` + atomic rename + dir `fsync`, strict `0600` reload check, persisted `EvictGeneration` / `AdvanceLeaseGeneration` watermarks and `RevokeFence` revocations).
- **`github.com/WillBeebe/catena-kit/portus/comlinkxfer`:**
  - Resumable artifact transport over authenticated, E2EE Comlink `handset.Phone` calls (NO SSH transport).
  - `portus/v2-binary` over Comlink's `CLKD\x02` binary data channel (`handset.BinaryCall`, zero base64 data inflation, receiver-driven credit flow control).
  - `portus/v1-range` fallback over encrypted handset range packets intercepted via `HandleData`, sharing identical `SignedGrant` authorization and `.portus-<hash>.part` staging for seamless `v2 -> v1` mid-transfer resume.

## Verification

```sh
gofmt -l .
go vet ./...
go test -race -count=1 ./...
go list -f '{{if not .Standard}}{{.ImportPath}}{{end}}' $(go list -deps .)
go run ./cmd/portus demo
```
