package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/legatus"
)

func signCLIEvent(t *testing.T, rec legatus.EventRecord) legatus.EventEnvelope {
	t.Helper()
	var signSeed, encSeed [32]byte
	for i := range signSeed {
		signSeed[i] = byte(i + 10)
		encSeed[i] = byte(i + 50)
	}
	signPriv := ed25519.NewKeyFromSeed(signSeed[:])
	encPriv, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatalf("x25519: %v", err)
	}
	pub := legatus.EventPublicIdentity{
		Signing:    append([]byte(nil), signPriv.Public().(ed25519.PublicKey)...),
		Encryption: append([]byte(nil), encPriv.PublicKey().Bytes()...),
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal rec: %v", err)
	}
	sum := sha256.Sum256(recBytes)
	sig := ed25519.Sign(signPriv, []byte("nex-example/v1/"+legatus.EventDomain+"/"+hex.EncodeToString(sum[:])))
	return legatus.EventEnvelope{
		Schema:    legatus.EventSchema,
		Author:    pub,
		Record:    rec,
		Signature: sig,
	}
}

func TestCLIEventChainAndActionExpiryStrictEventsAndAtFlag(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	env := signCLIEvent(t, legatus.EventRecord{
		Component:        "nexum.release",
		Kind:             "approval",
		Action:           "signoff",
		Outcome:          "ok",
		Seq:              1,
		PrevDigest:       legatus.EventGenesisPrev,
		ObservedAtUnixMs: now.Add(-15 * time.Minute).UnixMilli(),
		Attrs: map[string]string{
			"action_id":  "release-gate-v3.5",
			"expires_at": "2026-12-18T12:30:00Z",
		},
	})
	head, err := env.Digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}

	validReportPath := filepath.Join(tmp, "signed-ok.json")
	rawValid, _ := json.Marshal(map[string]any{
		"schema":  legatus.SchemaVersion,
		"project": "nexum",
		"status":  "ok",
		"summary": "Signed release gate report.",
		"result": map[string]any{
			"event_chain": map[string]any{
				"expected_head": head,
				"events":        []legatus.EventEnvelope{env},
			},
		},
	})
	if err := os.WriteFile(validReportPath, rawValid, 0o600); err != nil {
		t.Fatalf("write valid report: %v", err)
	}

	// 1. Before expiry (12:00Z): validate -strict-events passes with exit 0.
	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", "-strict-events", "-at", "2026-12-18T12:00:00Z", validReportPath}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("validate before expiry exited %d, stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// 2. At/after expiry (12:30Z): validate -strict-events fails with exit 1 and reports expired action.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"validate", "-strict-events", "-format", "text", "-at", "2026-12-18T12:30:00Z", validReportPath}, strings.NewReader(""), &stdout, &stderr)
	if code != exitError {
		t.Fatalf("validate after expiry with -strict-events exited %d, want %d", code, exitError)
	}
	if !strings.Contains(stdout.String(), "ACTION_EXPIRY [expired]") || !strings.Contains(stdout.String(), "release-gate-v3.5") {
		t.Fatalf("expected expired action diagnostic in text output, got %q", stdout.String())
	}

	// 3. Render with -at after expiry includes expiry alert and signed chain verification in HTML.
	outHTML := filepath.Join(tmp, "release-gate.html")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"render", "-strict", "-title", "Nexum release checks", "-at", "2026-12-18T13:00:00Z", "-out", outHTML, validReportPath}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("render -strict exited %d, stderr=%s", code, stderr.String())
	}
	htmlBytes, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("read rendered HTML: %v", err)
	}
	if !bytes.Contains(htmlBytes, []byte("Event chain verified (1)")) || !bytes.Contains(htmlBytes, []byte("1 action expired")) {
		t.Fatalf("rendered HTML missing event chain or expired action badges")
	}

	// 4. Tampered event chain fails validate -strict-events and prints EVENT_CHAIN [invalid].
	tamperedEnv := env
	tamperedEnv.Record.Outcome = "forged"
	tamperedPath := filepath.Join(tmp, "tampered.json")
	rawTampered, _ := json.Marshal(map[string]any{
		"schema":  legatus.SchemaVersion,
		"project": "nexum",
		"status":  "ok",
		"summary": "Tampered chain report.",
		"result": map[string]any{
			"event_chain": []legatus.EventEnvelope{tamperedEnv},
		},
	})
	if err := os.WriteFile(tamperedPath, rawTampered, 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"validate", "-strict-events", "-format", "text", tamperedPath}, strings.NewReader(""), &stdout, &stderr)
	if code != exitError {
		t.Fatalf("validate tampered chain with -strict-events exited %d, want %d", code, exitError)
	}
	if !strings.Contains(stdout.String(), "EVENT_CHAIN [invalid]") {
		t.Fatalf("expected EVENT_CHAIN [invalid] diagnostic, got %q", stdout.String())
	}

	// 5. Invalid -at flag returns exitUsage (2).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"validate", "-at", "not-rfc3339", validReportPath}, strings.NewReader(""), &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("invalid -at exit = %d, want %d", code, exitUsage)
	}
}

// TestCLISelfReportRollupStrictEvents reproduces the witness pipeline:
// `validate -format json` output piped into `validate -strict-events -stdin`
// must succeed when the source has only active actions and verified chains.
func TestCLISelfReportRollupStrictEvents(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	env := signCLIEvent(t, legatus.EventRecord{
		Component: "nexum.release", Kind: "approval", Action: "signoff", Outcome: "ok",
		Seq: 1, PrevDigest: legatus.EventGenesisPrev,
		ObservedAtUnixMs: now.Add(-time.Minute).UnixMilli(),
		Attrs:            map[string]string{"action_id": "gate", "expires_at": "2026-12-18T12:30:00Z"},
	})
	raw, _ := json.Marshal(map[string]any{
		"schema": legatus.SchemaVersion, "project": "nexum", "status": "ok", "summary": "Signed gate.",
		"result": map[string]any{
			"event_chain":     []legatus.EventEnvelope{env},
			"action_expiries": []any{map[string]any{"action_id": "direct", "expires_at": "2026-12-18T13:00:00Z"}},
		},
	})
	src := filepath.Join(tmp, "active_action.json")
	if err := os.WriteFile(src, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Success: first-hop JSON self-report.
	var first, stderr bytes.Buffer
	if code := run([]string{"validate", "-strict-events", "-at", "2026-12-18T12:00:00Z", "-format", "json", src}, strings.NewReader(""), &first, &stderr); code != exitOK {
		t.Fatalf("first hop exit %d stdout=%s stderr=%s", code, first.String(), stderr.String())
	}
	if !strings.Contains(first.String(), `"action_expiry_counts"`) || !strings.Contains(first.String(), `"event_chain_counts"`) {
		t.Fatalf("self-report missing *_counts tallies: %s", first.String())
	}

	// Success: rollup hop over stdin must stay clean under -strict-events.
	var second bytes.Buffer
	stderr.Reset()
	if code := run([]string{"validate", "-strict-events", "-at", "2026-12-18T12:00:00Z", "-format", "text", "-stdin"}, bytes.NewReader(first.Bytes()), &second, &stderr); code != exitOK {
		t.Fatalf("rollup hop exit %d stdout=%s stderr=%s", code, second.String(), stderr.String())
	}
	if !strings.Contains(second.String(), "fleet=ok") || strings.Contains(second.String(), "ACTION_EXPIRY") {
		t.Fatalf("rollup hop should be fleet=ok with no ACTION_EXPIRY lines, got %q", second.String())
	}

	// Rejection: past expiry the first hop still fails closed under -strict-events.
	var expired bytes.Buffer
	stderr.Reset()
	if code := run([]string{"validate", "-strict-events", "-at", "2026-12-18T12:45:00Z", "-format", "json", src}, strings.NewReader(""), &expired, &stderr); code != exitError {
		t.Fatalf("expired first hop exit %d, want %d", code, exitError)
	}

	// The expired self-report (status attention) still re-ingests as a valid
	// report; its tallies are not re-interpreted as malformed input records.
	var rollupExpired bytes.Buffer
	stderr.Reset()
	if code := run([]string{"validate", "-strict-events", "-format", "text", "-stdin"}, bytes.NewReader(expired.Bytes()), &rollupExpired, &stderr); code != exitOK {
		t.Fatalf("rollup of expired self-report exit %d stdout=%s", code, rollupExpired.String())
	}
	if strings.Contains(rollupExpired.String(), "ACTION_EXPIRY [invalid]") || !strings.Contains(rollupExpired.String(), "1 valid") {
		t.Fatalf("unexpected rollup output: %q", rollupExpired.String())
	}
}
