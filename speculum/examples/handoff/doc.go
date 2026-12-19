// Package handoff verifies exported Nexum v3 TaskHandoff proofs against
// independently supplied task/result pins and local artifact files, emitting
// Legatus-compatible agent-report/v1 receipts for Speculum.
//
// Scope and trust boundary:
//
// This package performs strictly offline verification of JSON-serialized
// nex.TaskHandoff bundles exported from the Comlink/Nectere ecosystem (or
// constructed locally via public Nexum v3 APIs). It makes no network calls
// and makes no claim of live Comlink or Nectere exchange.
//
// Security invariants enforced by this package:
//   - Independently supplied pins: expectedTaskID and expectedResultHash must
//     be provided separately by the caller from an authenticated coordination
//     channel; they are never derived from the untrusted handoff bundle.
//   - Bounded inputs: both the JSON handoff payload and the local artifact
//     stream are strictly size-bounded before decoding/hashing.
//   - Strict JSON decoding: unknown fields, non-object roots, and trailing
//     JSON tokens or bytes are rejected.
//   - Cryptographic verification: nex.VerifyTaskHandoff verifies task
//     specification integrity, authority claim signature, attempt binding,
//     signed protocol transcript, and derived TaskResult hash.
//   - Accepted outcome & exact single chosen slot: verification requires
//     result.Outcome == nex.TaskAccepted and exactly one binding matching the
//     caller-chosen named slot.
//   - Local artifact integrity: the local artifact file is streamed through
//     SHA-256 and compared in constant time against the verified slot digest.
package handoff
