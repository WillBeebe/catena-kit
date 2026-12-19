package legatus

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type testEventIdentity struct {
	signPriv ed25519.PrivateKey
	pub      EventPublicIdentity
}

func fixedTestEventIdentity(t *testing.T, offset byte) testEventIdentity {
	t.Helper()
	var signSeed, encSeed [32]byte
	for i := range signSeed {
		signSeed[i] = byte(i+1) + offset
		encSeed[i] = byte(i+33) + offset
	}
	signPriv := ed25519.NewKeyFromSeed(signSeed[:])
	encPriv, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatalf("new x25519 key: %v", err)
	}
	return testEventIdentity{
		signPriv: signPriv,
		pub: EventPublicIdentity{
			Signing:    append([]byte(nil), signPriv.Public().(ed25519.PublicKey)...),
			Encryption: append([]byte(nil), encPriv.PublicKey().Bytes()...),
		},
	}
}

func mustSignEvent(t *testing.T, id testEventIdentity, rec EventRecord) EventEnvelope {
	t.Helper()
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	recSum := sha256.Sum256(recBytes)
	msg := []byte("nex-example/v1/" + EventDomain + "/" + hex.EncodeToString(recSum[:]))
	sig := ed25519.Sign(id.signPriv, msg)
	env := EventEnvelope{
		Schema:    EventSchema,
		Author:    id.pub,
		Record:    rec,
		Signature: sig,
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("signed envelope failed self-verify: %v", err)
	}
	return env
}

func mustSignChain(t *testing.T, id testEventIdentity, records []EventRecord) ([]EventEnvelope, string) {
	t.Helper()
	out := make([]EventEnvelope, 0, len(records))
	prevDigest := EventGenesisPrev
	for i, rec := range records {
		rec.Seq = uint64(i + 1)
		rec.PrevDigest = prevDigest
		env := mustSignEvent(t, id, rec)
		d, err := env.Digest()
		if err != nil {
			t.Fatalf("digest[%d]: %v", i, err)
		}
		prevDigest = d
		out = append(out, env)
	}
	return out, prevDigest
}

// TestNexumEventV1WireFormatGolden verifies byte-for-byte wire parity with
// github.com/WillBeebe/nexum/v3/event TestWireFormatGolden using stdlib only.
func TestNexumEventV1WireFormatGolden(t *testing.T) {
	id := fixedTestEventIdentity(t, 0)
	rec := EventRecord{
		Attrs:            map[string]string{"env": "test", "role": "worker"},
		Metrics:          map[string]int64{"duration_ms": 42},
		Component:        "nexum.kernel",
		Kind:             "lease",
		Action:           "claim",
		Outcome:          "ok",
		CodifyTarget:     "policy:lease/v1",
		SubjectDigest:    strings.Repeat("a", 64),
		PolicyDigest:     strings.Repeat("b", 64),
		PrevDigest:       EventGenesisPrev,
		Origin:           "node-1",
		Seq:              1,
		ObservedAtUnixMs: 1700000000123,
		Count:            1,
	}

	recJSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	wantRecJSON := `{"attrs":{"env":"test","role":"worker"},"metrics":{"duration_ms":42},` +
		`"component":"nexum.kernel","kind":"lease","action":"claim","outcome":"ok",` +
		`"codify_target":"policy:lease/v1",` +
		`"subject_digest":"` + strings.Repeat("a", 64) + `",` +
		`"policy_digest":"` + strings.Repeat("b", 64) + `",` +
		`"prev_digest":"genesis","origin":"node-1","seq":1,"observed_at_unix_ms":1700000000123,"count":1}`
	if string(recJSON) != wantRecJSON {
		t.Fatalf("record JSON mismatch:\n got: %s\nwant: %s", recJSON, wantRecJSON)
	}

	env := mustSignEvent(t, id, rec)
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	wantEnvJSON := fmt.Sprintf(
		`{"schema":"nexum/event/v1","author":{"signing_key":%q,"encryption_key":%q},"record":%s,"signature":%q}`,
		base64.StdEncoding.EncodeToString(id.pub.Signing),
		base64.StdEncoding.EncodeToString(id.pub.Encryption),
		wantRecJSON,
		base64.StdEncoding.EncodeToString(env.Signature),
	)
	if string(envJSON) != wantEnvJSON {
		t.Fatalf("envelope JSON mismatch:\n got: %s\nwant: %s", envJSON, wantEnvJSON)
	}

	wantDigestSum := sha256.Sum256(envJSON)
	wantDigest := hex.EncodeToString(wantDigestSum[:])
	gotDigest, err := env.Digest()
	if err != nil || gotDigest != wantDigest {
		t.Fatalf("Digest() = %q err=%v, want %q", gotDigest, err, wantDigest)
	}

	// Verify Public.ID() matches nex/message/v1/identity domain separation.
	idInput := fmt.Sprintf(
		"nex/message/v1/identity\x00{\"signing_key\":%q,\"encryption_key\":%q}",
		base64.StdEncoding.EncodeToString(id.pub.Signing),
		base64.StdEncoding.EncodeToString(id.pub.Encryption),
	)
	wantAuthorSum := sha256.Sum256([]byte(idInput))
	if gotID, wantID := id.pub.ID(), hex.EncodeToString(wantAuthorSum[:]); gotID != wantID {
		t.Fatalf("Author.ID() = %q, want %q", gotID, wantID)
	}
}

func TestInspectVerifiedEventChainAndRenderHTML(t *testing.T) {
	id := fixedTestEventIdentity(t, 0)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	obs1 := now.Add(-10 * time.Minute).UnixMilli()
	obs2 := now.Add(-5 * time.Minute).UnixMilli()
	obs3 := now.Add(-1 * time.Minute).UnixMilli()

	subjectDigest := strings.Repeat("c", 64)
	chain, headDigest := mustSignChain(t, id, []EventRecord{
		{
			Component:        "nexum.kernel",
			Kind:             "lease",
			Action:           "claim",
			Outcome:          "ok",
			ObservedAtUnixMs: obs1,
			Metrics:          map[string]int64{"ttl_ms": 3600000}, // active (+50m)
		},
		{
			Component:        "nectere.review",
			Kind:             "witness",
			Action:           "approve",
			Outcome:          "ok",
			SubjectDigest:    subjectDigest,
			ObservedAtUnixMs: obs2,
			Attrs: map[string]string{
				"action_id":        "release-approve",
				"expires_at":       "2026-12-18T13:00:00Z",
				"inspected_digest": subjectDigest,
			},
		},
		{
			Component:        "comlink.xfer",
			Kind:             "receipt",
			Action:           "deliver",
			Outcome:          "ok",
			ObservedAtUnixMs: obs3,
		},
	})

	payloadObj := map[string]any{
		"schema":  SchemaVersion,
		"project": "nexum",
		"status":  "ok",
		"summary": "Verified release handoff with signed event chain.",
		"result": map[string]any{
			"handoff_verified": true,
			"event_chain": map[string]any{
				"schema":        EventSchema,
				"pin_author_id": id.pub.ID(),
				"expected_head": headDigest,
				"events":        chain,
			},
		},
	}
	raw, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}

	data := Ingest([]Input{{Source: "nexum-signed.json", Data: raw}}, Options{
		Now: func() time.Time { return now },
	})
	if data.Counts.Valid != 1 || data.Counts.Invalid != 0 {
		t.Fatalf("unexpected ingest counts: %+v invalid=%+v", data.Counts, data.Invalid)
	}
	if data.Counts.VerifiedEventChains != 1 || data.Counts.InvalidEventChains != 0 {
		t.Fatalf("unexpected event chain counts: %+v", data.Counts)
	}
	if data.Counts.ActiveActions != 2 || data.Counts.ExpiredActions != 0 || data.Counts.ChangedActions != 0 {
		t.Fatalf("unexpected action expiry counts: %+v", data.Counts)
	}
	if data.FleetStatus != FleetOK {
		t.Fatalf("fleet status = %s, want ok", data.FleetStatus)
	}

	rep := data.Reports[0]
	if rep.EventChain == nil || rep.EventChain.Status != EventChainVerified {
		t.Fatalf("expected verified event chain, got %+v", rep.EventChain)
	}
	if rep.EventChain.EventCount != 3 || rep.EventChain.VerifiedCount != 3 || rep.EventChain.HeadDigest != headDigest {
		t.Fatalf("unexpected event chain summary: %+v", rep.EventChain)
	}
	if rep.EventChain.HeadMatched == nil || !*rep.EventChain.HeadMatched {
		t.Fatalf("expected HeadMatched=true, got %+v", rep.EventChain.HeadMatched)
	}
	if rep.ActionExpiry == nil || rep.ActionExpiry.Active != 2 {
		t.Fatalf("unexpected action expiry summary: %+v", rep.ActionExpiry)
	}
	for _, item := range rep.ActionExpiry.Items {
		if !item.FromVerifiedEvent {
			t.Errorf("expected action item %q to record FromVerifiedEvent=true", item.Action)
		}
	}

	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		t.Fatalf("RenderHTMLBytes: %v", err)
	}
	doc := string(htmlBytes)
	for _, want := range []string{
		"Event chain verified (3)",
		"2 active actions",
		"Signed Event Chain (nexum/event/v1)",
		"Action Expiry &amp; Integrity",
		headDigest,
		"release-approve",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("rendered HTML missing %q", want)
		}
	}
}

func TestInspectEventChainRejectsTamperingAndPinMismatches(t *testing.T) {
	id := fixedTestEventIdentity(t, 1)
	otherID := fixedTestEventIdentity(t, 2)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	baseRecords := []EventRecord{
		{Component: "nexum", Kind: "lease", Action: "claim", Outcome: "ok", ObservedAtUnixMs: now.UnixMilli()},
		{Component: "nexum", Kind: "work", Action: "report", Outcome: "ok", ObservedAtUnixMs: now.UnixMilli() + 1000},
	}

	t.Run("tampered record invalidates signature", func(t *testing.T) {
		chain, _ := mustSignChain(t, id, baseRecords)
		chain[1].Record.Outcome = "tampered"
		if err := VerifyEventChain(chain, ""); err == nil {
			t.Fatalf("expected VerifyEventChain to fail on tampered record")
		}
		summary := inspectChainViaReport(t, chain, "", "", now)
		if summary.Status != EventChainInvalid || !strings.Contains(summary.Error, "invalid signature") {
			t.Fatalf("expected invalid signature failure, got %+v", summary)
		}
		if !summary.Events[0].Verified || summary.Events[1].Verified {
			t.Fatalf("expected event[0] verified and event[1] invalid: %+v", summary.Events)
		}
	})

	t.Run("broken prev_digest link", func(t *testing.T) {
		env1 := mustSignEvent(t, id, EventRecord{
			Component: "nexum", Kind: "lease", Action: "claim", Seq: 1, PrevDigest: EventGenesisPrev, ObservedAtUnixMs: now.UnixMilli(),
		})
		env2 := mustSignEvent(t, id, EventRecord{
			Component: "nexum", Kind: "work", Action: "report", Seq: 2, PrevDigest: strings.Repeat("0", 64), ObservedAtUnixMs: now.UnixMilli(),
		})
		summary := inspectChainViaReport(t, []EventEnvelope{env1, env2}, "", "", now)
		if summary.Status != EventChainInvalid || !strings.Contains(summary.Error, "prev_digest mismatch") {
			t.Fatalf("expected prev_digest mismatch, got %+v", summary)
		}
	})

	t.Run("non-sequential seq", func(t *testing.T) {
		env1 := mustSignEvent(t, id, EventRecord{
			Component: "nexum", Kind: "lease", Action: "claim", Seq: 1, PrevDigest: EventGenesisPrev, ObservedAtUnixMs: now.UnixMilli(),
		})
		d1, _ := env1.Digest()
		env2 := mustSignEvent(t, id, EventRecord{
			Component: "nexum", Kind: "work", Action: "report", Seq: 3, PrevDigest: d1, ObservedAtUnixMs: now.UnixMilli(),
		})
		summary := inspectChainViaReport(t, []EventEnvelope{env1, env2}, "", "", now)
		if summary.Status != EventChainInvalid || !strings.Contains(summary.Error, "non-sequential seq") {
			t.Fatalf("expected non-sequential seq error, got %+v", summary)
		}
	})

	t.Run("missing genesis on seq 1", func(t *testing.T) {
		env1 := mustSignEvent(t, id, EventRecord{
			Component: "nexum", Kind: "lease", Action: "claim", Seq: 1, PrevDigest: "", ObservedAtUnixMs: now.UnixMilli(),
		})
		summary := inspectChainViaReport(t, []EventEnvelope{env1}, "", "", now)
		if summary.Status != EventChainInvalid || !strings.Contains(summary.Error, "genesis") {
			t.Fatalf("expected genesis error, got %+v", summary)
		}
	})

	t.Run("pin_author_id mismatch", func(t *testing.T) {
		chain, _ := mustSignChain(t, id, baseRecords)
		summary := inspectChainViaReport(t, chain, otherID.pub.ID(), "", now)
		if summary.Status != EventChainInvalid || !strings.Contains(summary.Error, "author mismatch") {
			t.Fatalf("expected author mismatch, got %+v", summary)
		}
	})

	t.Run("expected_head mismatch detects change between inspection and approval", func(t *testing.T) {
		chain, _ := mustSignChain(t, id, baseRecords)
		summary := inspectChainViaReport(t, chain, id.pub.ID(), strings.Repeat("f", 64), now)
		if summary.Status != EventChainInvalid || !strings.Contains(summary.Error, "head digest mismatch") {
			t.Fatalf("expected head digest mismatch, got %+v", summary)
		}
		if summary.HeadMatched == nil || *summary.HeadMatched {
			t.Fatalf("expected HeadMatched=false, got %+v", summary.HeadMatched)
		}
	})

	t.Run("low-order zero X25519 key rejected", func(t *testing.T) {
		badPub := EventPublicIdentity{
			Signing:    id.pub.Signing,
			Encryption: make([]byte, 32), // all zeros
		}
		if err := badPub.Validate(); err == nil {
			t.Fatalf("expected all-zero X25519 key to be rejected")
		}
	})

	t.Run("unrelated result.events array ignored cleanly", func(t *testing.T) {
		raw := []byte(`{"schema":"agent-report/v1","project":"fabrica","status":"ok","summary":"Simulated trace.","result":{"events":[{"at_sec":0,"action":"reserve"}]}}`)
		data := Ingest([]Input{{Source: "fabrica.json", Data: raw}}, Options{Now: func() time.Time { return now }})
		if data.Counts.Valid != 1 || data.Reports[0].EventChain != nil {
			t.Fatalf("unrelated events array must not trigger EventChain inspection: %+v", data.Reports[0].EventChain)
		}
	})

	t.Run("nexum/event/v1 inside result.events is detected and verified", func(t *testing.T) {
		chain, head := mustSignChain(t, id, baseRecords)
		raw, _ := json.Marshal(map[string]any{
			"schema":  SchemaVersion,
			"project": "comlink",
			"status":  "ok",
			"summary": "Signed events array.",
			"result":  map[string]any{"events": chain},
		})
		data := Ingest([]Input{{Source: "comlink.json", Data: raw}}, Options{Now: func() time.Time { return now }})
		if data.Reports[0].EventChain == nil || data.Reports[0].EventChain.Status != EventChainVerified || data.Reports[0].EventChain.HeadDigest != head {
			t.Fatalf("expected verified chain from result.events, got %+v", data.Reports[0].EventChain)
		}
	})
}

func inspectChainViaReport(t *testing.T, chain []EventEnvelope, pinAuthor, expectedHead string, now time.Time) *EventChainSummary {
	t.Helper()
	var chainVal any = chain
	if pinAuthor != "" || expectedHead != "" {
		wrapper := map[string]any{"events": chain}
		if pinAuthor != "" {
			wrapper["pin_author_id"] = pinAuthor
		}
		if expectedHead != "" {
			wrapper["expected_head"] = expectedHead
		}
		chainVal = wrapper
	}
	raw, err := json.Marshal(map[string]any{
		"schema":  SchemaVersion,
		"project": "nexum",
		"status":  "ok",
		"summary": "Chain verification test.",
		"result":  map[string]any{"event_chain": chainVal},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	data := Ingest([]Input{{Source: "test.json", Data: raw}}, Options{Now: func() time.Time { return now }})
	if data.Counts.Valid != 1 {
		t.Fatalf("expected valid report, got invalid=%+v", data.Invalid)
	}
	if data.Reports[0].EventChain == nil {
		t.Fatalf("expected non-nil EventChainSummary")
	}
	if data.Reports[0].EventChain.Status == EventChainInvalid && data.FleetStatus != FleetAttention {
		t.Fatalf("expected FleetAttention on invalid event chain, got %s", data.FleetStatus)
	}
	return data.Reports[0].EventChain
}

func TestActionExpiryBoundaryChangedAndInvalidEscaping(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	d1 := strings.Repeat("1", 64)
	d2 := strings.Repeat("2", 64)

	raw := []byte(fmt.Sprintf(`{
  "schema": "agent-report/v1",
  "project": "nectere",
  "status": "ok",
  "summary": "Release gate actions evaluated.",
  "result": {
    "action_expiries": [
      {
        "action_id": "act-active",
        "expires_at": "2026-12-18T12:00:01Z",
        "inspected_digest": %q,
        "approved_digest": %q
      },
      {
        "action_id": "act-exact-boundary-expired",
        "expires_at": "2026-12-18T12:00:00Z"
      },
      {
        "action_id": "act-height-expired",
        "expires_at_height": 20,
        "current_height": 20
      },
      {
        "action_id": "act-changed-<script>alert(9)</script>",
        "expires_at": "2026-12-18T15:00:00Z",
        "inspected_digest": %q,
        "approved_digest": %q
      },
      {
        "action_id": "act-malformed-time",
        "expires_at": "not-a-timestamp"
      }
    ]
  }
}`, d1, d1, d1, d2))

	data := Ingest([]Input{{Source: "actions.json", Data: raw}}, Options{
		Now: func() time.Time { return now },
	})
	if data.Counts.Valid != 1 {
		t.Fatalf("expected valid report, got invalid=%+v", data.Invalid)
	}
	if data.FleetStatus != FleetAttention {
		t.Fatalf("expected FleetAttention when actions expired/changed/invalid, got %s", data.FleetStatus)
	}
	if data.Counts.ActiveActions != 1 || data.Counts.ExpiredActions != 2 || data.Counts.ChangedActions != 1 || data.Counts.InvalidActionExpiries != 1 {
		t.Fatalf("unexpected action counts: %+v", data.Counts)
	}

	ae := data.Reports[0].ActionExpiry
	if ae == nil || len(ae.Items) != 5 {
		t.Fatalf("unexpected ActionExpirySummary: %+v", ae)
	}
	wantStatuses := []ActionExpiryStatus{
		ActionExpiryActive,
		ActionExpiryExpired,
		ActionExpiryExpired,
		ActionExpiryChanged,
		ActionExpiryInvalid,
	}
	for i, want := range wantStatuses {
		if ae.Items[i].Status != want {
			t.Errorf("item[%d] (%s) status = %s, want %s (detail=%q)", i, ae.Items[i].Action, ae.Items[i].Status, want, ae.Items[i].Detail)
		}
	}

	// Render HTML and verify XSS inside action_id is strictly escaped and callout renders.
	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		t.Fatalf("RenderHTMLBytes: %v", err)
	}
	if bytes.Contains(htmlBytes, []byte("<script>alert(9)</script>")) {
		t.Fatalf("unescaped script tag leaked via action_id into rendered HTML")
	}
	if !bytes.Contains(htmlBytes, []byte("Action expiry or approval-pin alert:")) {
		t.Fatalf("expected action expiry alert callout in HTML")
	}
	if !bytes.Contains(htmlBytes, []byte("act-changed-&lt;script&gt;alert(9)&lt;/script&gt;")) {
		t.Fatalf("expected escaped action_id in HTML")
	}
}
