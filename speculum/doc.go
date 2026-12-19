// Package speculum creates and verifies independent reproduction reports for
// build artifacts.
//
// Speculum is an offline, deterministic attestation and comparison library built
// on public Nexum v3 identity and signed-packet primitives
// (github.com/WillBeebe/nexum/v3/nex). Builders generate separate Ed25519
// identities, attest local build artifacts with streaming SHA-256 digests,
// source revisions, and build recipe digests, and exchange signed
// AttestationEnvelopes. Verifiers compare two attestations against separately
// pinned public keys and (optionally or strictly) against actual local artifact
// files.
//
// Speculum strictly separates three comparison verdicts:
//   - VerdictReproduced ("reproduced", agent-report status "ok"): two distinct,
//     separately pinned builders signed matching artifact digests for the same
//     source revision and build recipe (and, when supplied, the actual files
//     match their attestations and are byte-for-byte identical).
//   - VerdictSignedMismatch ("signed_mismatch", agent-report status
//     "attention"): two distinct, separately pinned builders produced valid
//     attestations for the same source revision and build recipe (and any
//     supplied files match their respective attestations), yet the produced
//     artifacts differ. This is a verified non-reproducibility finding, not an
//     input error.
//   - VerdictUnverifiable ("unverifiable", agent-report status "error"):
//     verification failed due to missing data, malformed JSON, invalid or
//     mismatched pinned keys, tampered envelopes, signature failure, same
//     signer, source/recipe mismatch, or local file mismatch.
//
// Security non-goal: speculum never executes build commands, shell scripts, or
// user-supplied binaries. Build execution remains strictly outside speculum.
package speculum
