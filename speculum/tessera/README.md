# Tessera

[Speculum](../README.md) · [Testis](../testis/README.md) · [Forma](../forma/README.md)

Tessera (`github.com/WillBeebe/catena-kit/speculum/tessera`) is an offline pairing library and CLI for two operators who want to compare their work. It records which public identity belongs to the owner and which belongs to the independent witness. A verifier can check the exact same pairing before using it in Testis.

## Try it

Use Go 1.26 or later. The in-memory demo generates two identities, changes the witness and verifies that the old pair fails under the new fingerprint.

```sh
go run ../cmd/tessera demo
```

## Pair two operators

This local rehearsal uses one computer and requires `jq`. For an independent check, each operator runs only their own key generation step on their own trusted host. Exchange **only** the public files. Confirm each full public ID separately over an authenticated channel you already trust. A label or ID printed inside a file received from a stranger proves no identity.

```sh
set -eu
work=$(mktemp -d)
go build -o "$work/tessera" ../cmd/tessera
"$work/tessera" keygen --dir "$work/owner" --label owner > "$work/owner-report.json"
"$work/tessera" keygen --dir "$work/witness" --label witness > "$work/witness-report.json"

owner_id=$(jq -er .result.public_id "$work/owner-report.json")
witness_id=$(jq -er .result.public_id "$work/witness-report.json")
"$work/tessera" pair \
  --owner "$work/owner/public.json" --owner-id "$owner_id" \
  --witness "$work/witness/public.json" --witness-id "$witness_id" \
  --out "$work/pair.json" > "$work/pair-report.json"

pin=$(jq -er .result.pair_sha256 "$work/pair-report.json")
"$work/tessera" verify --pair "$work/pair.json" --pair-sha256 "$pin"
```

Each operator can produce the same pair locally. Compare the two fingerprints and retain the agreed value independently of the file. Verify against that value before using the record. Never distribute `private.json`. It contains plaintext signing and encryption keys. The command creates a new directory with mode 0700 and uses Speculum's key file formats, including mode 0600 on the private key. Use a trusted parent directory and a filesystem that supports hard links. Existing keys and pair files are never overwritten.

## Replace a witness

When the witness changes machines, independently confirm its new public ID before rotating. The old pair fingerprint and the new identity pin are both required.

```sh
"$work/tessera" keygen --dir "$work/new" --label successor > "$work/new-report.json"
new_id=$(jq -er .result.public_id "$work/new-report.json")
"$work/tessera" rotate \
  --pair "$work/pair.json" --pair-sha256 "$pin" --role witness \
  --replacement "$work/new/public.json" --replacement-id "$new_id" \
  --out "$work/next.json" > "$work/next-report.json"
next_pin=$(jq -er .result.pair_sha256 "$work/next-report.json")
"$work/tessera" verify --pair "$work/next.json" --pair-sha256 "$next_pin"
```

Use `--role owner` to replace the owner instead. Rotation requires fresh signing and encryption keys for the selected role. The other role stays unchanged. Replace the retained fingerprint on every verifier explicitly. An operator still using the old pin will continue to accept the old record. Tessera has no network, automatic revocation, private key recovery or central database.

## Format and limits

Each successful operation writes one `agent-report/v1` object on stdout. Failures produce an error on stderr and a nonzero exit code. The pairing file contains only `schema` (`tessera/pair/v1`), `owner` and `witness`, in that order. Both identities use Nexum's `nex.Public` JSON encoding. The fingerprint is the lowercase SHA-256 digest of compact JSON followed by one LF. Reformatting changes the fingerprint.

The Go package exports `NewPair`, `Pair.Marshal`, `Verify` and `Rotate`. Two distinct identities can still belong to the same person. Pairing neither proves control of private keys nor authorizes any work. Downstream consumers must verify signed requests and results under their own policies.

```sh
go test -race ./...
go vet ./...
```

## Infrastructure for cooperation

Run these examples from the `tessera` directory. See the [Testis reproduction guide](../testis/README.md) for the end-to-end workflow.
