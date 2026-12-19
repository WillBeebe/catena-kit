package legatus

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSelfReportRoundTripsThroughIngest verifies a Legatus self-report carrying
// event-chain and action-expiry tallies re-ingests without tripping its own
// input-schema inspectors (regression: "action_expiries" object collision).
func TestSelfReportRoundTripsThroughIngest(t *testing.T) {
	id := fixedTestEventIdentity(t, 3)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	chain, head := mustSignChain(t, id, []EventRecord{{
		Component: "nexum", Kind: "approval", Action: "signoff", Outcome: "ok",
		ObservedAtUnixMs: now.Add(-time.Minute).UnixMilli(),
		Attrs:            map[string]string{"action_id": "gate", "expires_at": "2026-12-18T13:00:00Z"},
	}})
	src, _ := json.Marshal(map[string]any{
		"schema": SchemaVersion, "project": "nexum", "status": "ok", "summary": "Signed gate.",
		"result": map[string]any{"event_chain": map[string]any{"expected_head": head, "events": chain}},
	})
	clock := func() time.Time { return now }

	first := Ingest([]Input{{Source: "src.json", Data: src}}, Options{Now: clock})
	if first.FleetStatus != FleetOK || first.Counts.ActiveActions != 1 || first.Counts.VerifiedEventChains != 1 {
		t.Fatalf("first pass: fleet=%s counts=%+v", first.FleetStatus, first.Counts)
	}
	self, err := BuildSelfReport("validate", first, "", nil)
	if err != nil {
		t.Fatalf("BuildSelfReport: %v", err)
	}
	if self.Status != StatusOK {
		t.Fatalf("self-report status = %s, want ok", self.Status)
	}
	var res map[string]any
	if err := json.Unmarshal(self.Result, &res); err != nil {
		t.Fatalf("decode self-report result: %v", err)
	}
	for _, reserved := range []string{"action_expiry", "action_expiries", "actions", "event_chain", "events", "expires_at"} {
		if _, ok := res[reserved]; ok {
			t.Fatalf("self-report result must not use inspected input key %q", reserved)
		}
	}
	if _, ok := res["action_expiry_counts"]; !ok {
		t.Fatalf("self-report missing action_expiry_counts: %v", res)
	}
	if _, ok := res["event_chain_counts"]; !ok {
		t.Fatalf("self-report missing event_chain_counts: %v", res)
	}

	raw, _ := json.Marshal(self)
	second := Ingest([]Input{{Source: "self.json", Data: raw}}, Options{Now: clock})
	if second.Counts.Valid != 1 || second.FleetStatus != FleetOK {
		t.Fatalf("rollup pass: fleet=%s counts=%+v invalid=%+v", second.FleetStatus, second.Counts, second.Invalid)
	}
	if r := second.Reports[0]; r.ActionExpiry != nil || r.EventChain != nil {
		t.Fatalf("rollup must not re-inspect tallies: expiry=%+v chain=%+v", r.ActionExpiry, r.EventChain)
	}
}

// TestMalformedTailEventClearsHeadDigest ensures a malformed trailing entry
// never leaves the preceding event's digest reported as the chain head.
func TestMalformedTailEventClearsHeadDigest(t *testing.T) {
	id := fixedTestEventIdentity(t, 4)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	chain, validHead := mustSignChain(t, id, []EventRecord{{
		Component: "nexum", Kind: "lease", Action: "claim", ObservedAtUnixMs: now.UnixMilli(),
	}})

	t.Run("malformed tail", func(t *testing.T) {
		summary := InspectEventChain(map[string]any{
			"event_chain": []any{toAny(t, chain[0]), map[string]any{"schema": EventSchema, "bogus": true}},
		})
		if summary == nil || summary.Status != EventChainInvalid {
			t.Fatalf("expected invalid chain, got %+v", summary)
		}
		if summary.HeadDigest != "" {
			t.Fatalf("HeadDigest = %q after malformed tail, want empty (stale head was %q)", summary.HeadDigest, validHead)
		}
	})

	t.Run("malformed middle breaks following link", func(t *testing.T) {
		summary := InspectEventChain(map[string]any{
			"event_chain": []any{"not-an-object", toAny(t, chain[0])},
		})
		if summary == nil || summary.Status != EventChainInvalid {
			t.Fatalf("expected invalid chain, got %+v", summary)
		}
		if summary.Events[1].Verified {
			t.Fatalf("event after malformed entry must not verify: %+v", summary.Events[1])
		}
	})

	t.Run("valid chain keeps head", func(t *testing.T) {
		summary := InspectEventChain(map[string]any{"event_chain": []any{toAny(t, chain[0])}})
		if summary == nil || summary.Status != EventChainVerified || summary.HeadDigest != validHead {
			t.Fatalf("expected verified head %q, got %+v", validHead, summary)
		}
	})
}

func toAny(t *testing.T, env EventEnvelope) any {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// TestInspectActionExpiryAcceptsFloat64Heights covers direct Go callers whose
// maps come from json.Unmarshal (numbers decode as float64).
func TestInspectActionExpiryAcceptsFloat64Heights(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var result map[string]any
	if err := json.Unmarshal([]byte(`{"action_expiries":[
		{"action_id":"active","expires_at_height":20,"current_height":19},
		{"action_id":"expired","expires_at_height":20,"current_height":20},
		{"action_id":"fractional","expires_at_height":20.5,"current_height":1},
		{"action_id":"negative","expires_at_height":20,"current_height":-1},
		{"action_id":"huge","expires_at_height":1e300}
	]}`), &result); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	summary := InspectActionExpiry(result, nil, now)
	want := []ActionExpiryStatus{ActionExpiryActive, ActionExpiryExpired, ActionExpiryInvalid, ActionExpiryInvalid, ActionExpiryInvalid}
	if summary == nil || len(summary.Items) != len(want) {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	for i, w := range want {
		if summary.Items[i].Status != w {
			t.Errorf("item %q status = %s, want %s (%s)", summary.Items[i].Action, summary.Items[i].Status, w, summary.Items[i].Detail)
		}
	}
	if summary.Items[0].ExpiresAtHeight != 20 || summary.Items[0].CurrentHeight != 19 {
		t.Fatalf("heights not parsed: %+v", summary.Items[0])
	}
}

// TestMaxInt64InputLimitDoesNotOverflow guards maxBytes+1 wraparound in reads.
func TestMaxInt64InputLimitDoesNotOverflow(t *testing.T) {
	payload := []byte(`{"schema":"agent-report/v1","project":"nexum","status":"ok","summary":"ok","result":{}}`)
	path := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if in := ReadFileInput(path, math.MaxInt64); in.Err != nil || string(in.Data) != string(payload) {
		t.Fatalf("ReadFileInput(MaxInt64) data=%q err=%v", in.Data, in.Err)
	}
	if in := ReadLimited(strings.NewReader(string(payload)), "<stdin>", math.MaxInt64); in.Err != nil || string(in.Data) != string(payload) {
		t.Fatalf("ReadLimited(MaxInt64) data=%q err=%v", in.Data, in.Err)
	}
	inputs, err := ReadDirInputs(filepath.Dir(path), math.MaxInt64)
	if err != nil || len(inputs) != 1 || string(inputs[0].Data) != string(payload) {
		t.Fatalf("ReadDirInputs(MaxInt64) inputs=%+v err=%v", inputs, err)
	}
}
