package legatus

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// EventSchema is the frozen Nexum codifiable event wire schema identifier.
	EventSchema = "nexum/event/v1"

	// EventDomain is the Nexum signing domain for nexum/event/v1 envelopes.
	EventDomain = "nexum/codifiable-event/v1"

	// EventGenesisPrev is the sentinel prev_digest for the first event in a chain.
	EventGenesisPrev = "genesis"

	// EventMaxAttrs bounds attribute map cardinality in nexum/event/v1 records.
	EventMaxAttrs = 16

	// EventMaxMetrics bounds metric map cardinality in nexum/event/v1 records.
	EventMaxMetrics = 16

	// EventMaxTokenLen bounds identifier tokens in nexum/event/v1 records.
	EventMaxTokenLen = 96

	// EventMaxValueLen bounds attribute values in nexum/event/v1 records.
	EventMaxValueLen = 256

	// EventMaxEnvelopeBytes bounds marshaled nexum/event/v1 envelope size.
	EventMaxEnvelopeBytes = 16384

	// EventMaxChainLen bounds the number of envelopes inspected per report.
	EventMaxChainLen = 1024

	// ActionExpiryMaxItems bounds the number of action-expiry records inspected per report.
	ActionExpiryMaxItems = 256

	eventPublicIDPrefix = "nex/message/v1/identity\x00{\"signing_key\":"
	eventPublicIDMiddle = ",\"encryption_key\":"
	eventSignPrefix     = "nex-example/v1/" + EventDomain + "/"
)

var eventX25519LowOrderProbe = func() *ecdh.PrivateKey {
	var probe [32]byte
	probe[0] = 1
	k, err := ecdh.X25519().NewPrivateKey(probe[:])
	if err != nil {
		panic("legatus: failed to initialize X25519 probe key: " + err.Error())
	}
	return k
}()

// EventPublicIdentity matches nexum/v3/nex.Public on the wire byte-for-byte.
type EventPublicIdentity struct {
	Signing    []byte `json:"signing_key"`
	Encryption []byte `json:"encryption_key"`
}

// ID computes the self-certifying lowercase 64-hex identity digest matching
// nexum/v3/nex.Public.ID() byte-for-byte.
func (p EventPublicIdentity) ID() string {
	var buf bytes.Buffer
	buf.Grow(len(eventPublicIDPrefix) + len(eventPublicIDMiddle) + 128)
	buf.WriteString(eventPublicIDPrefix)
	writeJSONBase64OrNull(&buf, p.Signing)
	buf.WriteString(eventPublicIDMiddle)
	writeJSONBase64OrNull(&buf, p.Encryption)
	buf.WriteByte('}')
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

// ShortID returns the first 12 lowercase hex characters of ID().
func (p EventPublicIdentity) ShortID() string {
	id := p.ID()
	if len(id) <= 12 {
		return id
	}
	return id[:12]
}

// Validate checks Ed25519 signing key length and non-low-order X25519 encryption key validity.
func (p EventPublicIdentity) Validate() error {
	if len(p.Signing) != ed25519.PublicKeySize || len(p.Encryption) != 32 {
		return errors.New("event: invalid author public key length")
	}
	var nonZero byte
	for _, b := range p.Encryption {
		nonZero |= b
	}
	if nonZero == 0 {
		return errors.New("event: invalid zero encryption public key")
	}
	peer, err := ecdh.X25519().NewPublicKey(p.Encryption)
	if err != nil {
		return fmt.Errorf("event: invalid encryption public key: %w", err)
	}
	if _, err := eventX25519LowOrderProbe.ECDH(peer); err != nil {
		return fmt.Errorf("event: low-order encryption public key: %w", err)
	}
	return nil
}

func writeJSONBase64OrNull(buf *bytes.Buffer, b []byte) {
	if b == nil {
		buf.WriteString("null")
		return
	}
	buf.WriteByte('"')
	buf.WriteString(base64.StdEncoding.EncodeToString(b))
	buf.WriteByte('"')
}

// EventRecord matches the frozen nexum/v3/event.Record wire schema verbatim.
// Field declaration order and JSON tags must stay identical to nexum/v3/event.Record
// so json.Marshal reproduces the signed byte digest byte-for-byte.
type EventRecord struct {
	Attrs            map[string]string `json:"attrs,omitempty"`
	Metrics          map[string]int64  `json:"metrics,omitempty"`
	Component        string            `json:"component"`
	Kind             string            `json:"kind"`
	Action           string            `json:"action"`
	Outcome          string            `json:"outcome,omitempty"`
	CodifyTarget     string            `json:"codify_target,omitempty"`
	SubjectDigest    string            `json:"subject_digest,omitempty"`
	PolicyDigest     string            `json:"policy_digest,omitempty"`
	PrevDigest       string            `json:"prev_digest,omitempty"`
	Origin           string            `json:"origin,omitempty"`
	Seq              uint64            `json:"seq,omitempty"`
	ObservedAtUnixMs int64             `json:"observed_at_unix_ms"`
	Count            int64             `json:"count,omitempty"`
}

// Validate checks every structural, token, digest, and cardinality invariant of r.
func (r EventRecord) Validate() error {
	if len(r.Attrs) > EventMaxAttrs {
		return fmt.Errorf("event: attrs count %d exceeds %d", len(r.Attrs), EventMaxAttrs)
	}
	if len(r.Metrics) > EventMaxMetrics {
		return fmt.Errorf("event: metrics count %d exceeds %d", len(r.Metrics), EventMaxMetrics)
	}
	if !isEventToken(r.Component) {
		return errors.New("event: invalid component")
	}
	if !isEventToken(r.Kind) {
		return errors.New("event: invalid kind")
	}
	if !isEventToken(r.Action) {
		return errors.New("event: invalid action")
	}
	if r.Outcome != "" && !isEventToken(r.Outcome) {
		return errors.New("event: invalid outcome")
	}
	if r.CodifyTarget != "" && !isEventToken(r.CodifyTarget) {
		return errors.New("event: invalid codify_target")
	}
	if r.Origin != "" && !isEventToken(r.Origin) {
		return errors.New("event: invalid origin")
	}
	if r.SubjectDigest != "" && !isLowerHex64(r.SubjectDigest) {
		return errors.New("event: invalid subject_digest")
	}
	if r.PolicyDigest != "" && !isLowerHex64(r.PolicyDigest) {
		return errors.New("event: invalid policy_digest")
	}
	if r.PrevDigest != "" && r.PrevDigest != EventGenesisPrev && !isLowerHex64(r.PrevDigest) {
		return errors.New("event: invalid prev_digest")
	}
	if r.ObservedAtUnixMs < 0 {
		return errors.New("event: observed_at_unix_ms must be non-negative")
	}
	if r.Count < 0 {
		return errors.New("event: count must be non-negative")
	}
	attrKeys := make([]string, 0, len(r.Attrs))
	for k := range r.Attrs {
		attrKeys = append(attrKeys, k)
	}
	sort.Strings(attrKeys)
	for _, k := range attrKeys {
		if !isEventToken(k) {
			return errors.New("event: invalid attr key")
		}
		v := r.Attrs[k]
		if len(v) > EventMaxValueLen {
			return fmt.Errorf("event: attr %q value length %d exceeds %d", k, len(v), EventMaxValueLen)
		}
		if !utf8.ValidString(v) {
			return fmt.Errorf("event: attr %q value is not valid UTF-8", k)
		}
		if strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("event: attr %q value contains disallowed control character", k)
		}
	}
	metricKeys := make([]string, 0, len(r.Metrics))
	for k := range r.Metrics {
		metricKeys = append(metricKeys, k)
	}
	sort.Strings(metricKeys)
	for _, k := range metricKeys {
		if !isEventToken(k) {
			return errors.New("event: invalid metric key")
		}
	}
	return nil
}

// EventEnvelope matches the frozen nexum/v3/event.Envelope wire schema verbatim.
type EventEnvelope struct {
	Schema    string              `json:"schema"`
	Author    EventPublicIdentity `json:"author"`
	Record    EventRecord         `json:"record"`
	Signature []byte              `json:"signature"`
}

// Digest computes the lowercase 64-hex SHA-256 of the canonical JSON envelope,
// matching nexum/v3/event.Envelope.Digest() byte-for-byte.
func (e EventEnvelope) Digest() (string, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Verify validates e's schema, record bounds, author identity, serialized size
// bound, and Ed25519 signature over Record under EventDomain.
func (e EventEnvelope) Verify() error {
	if e.Schema != EventSchema {
		return errors.New("event: unsupported schema")
	}
	if err := e.Record.Validate(); err != nil {
		return err
	}
	if len(e.Author.Signing) > EventMaxEnvelopeBytes || len(e.Author.Encryption) > EventMaxEnvelopeBytes || len(e.Signature) > EventMaxEnvelopeBytes {
		return fmt.Errorf("event: envelope exceeds %d bytes", EventMaxEnvelopeBytes)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("event: marshal envelope: %w", err)
	}
	if len(raw) > EventMaxEnvelopeBytes {
		return fmt.Errorf("event: envelope exceeds %d bytes (%d)", EventMaxEnvelopeBytes, len(raw))
	}
	if err := e.Author.Validate(); err != nil {
		return err
	}
	if len(e.Signature) != ed25519.SignatureSize {
		return errors.New("event: invalid signature length")
	}
	recBytes, err := json.Marshal(e.Record)
	if err != nil {
		return fmt.Errorf("event: marshal record: %w", err)
	}
	recSum := sha256.Sum256(recBytes)
	signingInput := []byte(eventSignPrefix + hex.EncodeToString(recSum[:]))
	if !ed25519.Verify(ed25519.PublicKey(e.Author.Signing), signingInput, e.Signature) {
		return errors.New("event: verify signature: invalid signature")
	}
	return nil
}

// VerifyEventChain verifies every envelope in order, enforcing optional author
// pinning, strictly sequential Seq numbers, genesis prev_digest semantics,
// SHA-256 prev_digest chaining, and duplicate-envelope rejection.
func VerifyEventChain(envelopes []EventEnvelope, pinAuthorID string) error {
	if len(envelopes) > EventMaxChainLen {
		return fmt.Errorf("event: chain length %d exceeds maximum %d", len(envelopes), EventMaxChainLen)
	}
	var (
		prevSeq    uint64
		prevDigest string
		seen       = make(map[string]struct{}, len(envelopes))
	)
	for i, env := range envelopes {
		if err := env.Verify(); err != nil {
			return fmt.Errorf("event: chain[%d]: %w", i, err)
		}
		if pinAuthorID != "" && subtle.ConstantTimeCompare([]byte(env.Author.ID()), []byte(pinAuthorID)) != 1 {
			return fmt.Errorf("event: chain[%d]: author mismatch", i)
		}
		if i == 0 {
			if env.Record.Seq == 0 {
				return errors.New("event: chain[0]: seq must be >= 1")
			}
			if (env.Record.PrevDigest != "" || env.Record.Seq == 1) && env.Record.PrevDigest != EventGenesisPrev {
				return errors.New("event: chain[0]: prev_digest must be genesis")
			}
		} else {
			if prevSeq == math.MaxUint64 {
				return fmt.Errorf("event: chain[%d]: seq overflow after %d", i, prevSeq)
			}
			if env.Record.Seq != prevSeq+1 {
				return fmt.Errorf("event: chain[%d]: non-sequential seq %d (want %d)", i, env.Record.Seq, prevSeq+1)
			}
			if subtle.ConstantTimeCompare([]byte(env.Record.PrevDigest), []byte(prevDigest)) != 1 {
				return fmt.Errorf("event: chain[%d]: prev_digest mismatch", i)
			}
		}
		digest, err := env.Digest()
		if err != nil {
			return fmt.Errorf("event: chain[%d]: %w", i, err)
		}
		if _, dup := seen[digest]; dup {
			return fmt.Errorf("event: chain[%d]: duplicate envelope digest", i)
		}
		seen[digest] = struct{}{}
		prevSeq = env.Record.Seq
		prevDigest = digest
	}
	return nil
}

// EventChainStatus summarizes verification state for an embedded nexum/event/v1 chain.
type EventChainStatus string

const (
	EventChainVerified EventChainStatus = "verified"
	EventChainInvalid  EventChainStatus = "invalid"
	EventChainEmpty    EventChainStatus = "empty"
)

// InspectedEvent captures display-safe verified metadata for one event in a chain.
type InspectedEvent struct {
	Index            int               `json:"index"`
	Seq              uint64            `json:"seq"`
	Component        string            `json:"component"`
	Kind             string            `json:"kind"`
	Action           string            `json:"action"`
	Outcome          string            `json:"outcome,omitempty"`
	CodifyTarget     string            `json:"codify_target,omitempty"`
	Origin           string            `json:"origin,omitempty"`
	AuthorID         string            `json:"author_id,omitempty"`
	ObservedAt       string            `json:"observed_at,omitempty"`
	ObservedAtUnixMs int64             `json:"observed_at_unix_ms,omitempty"`
	SubjectDigest    string            `json:"subject_digest,omitempty"`
	PrevDigest       string            `json:"prev_digest,omitempty"`
	Digest           string            `json:"digest,omitempty"`
	Verified         bool              `json:"verified"`
	Error            string            `json:"error,omitempty"`
	attrs            map[string]string // retained for action-expiry inspection
	metrics          map[string]int64  // retained for action-expiry inspection
}

// ShortAuthorID returns the first 12 characters of the event author's identity digest.
func (e InspectedEvent) ShortAuthorID() string {
	return shortHex12(e.AuthorID)
}

// ShortDigest returns the first 12 characters of the event envelope digest.
func (e InspectedEvent) ShortDigest() string {
	return shortHex12(e.Digest)
}

// EventChainSummary captures parsed and verified nexum/event/v1 chain metadata
// embedded inside a report's result object.
type EventChainSummary struct {
	Schema          string           `json:"schema"`
	SourceKey       string           `json:"source_key"`
	Status          EventChainStatus `json:"status"`
	Error           string           `json:"error,omitempty"`
	EventCount      int              `json:"event_count"`
	VerifiedCount   int              `json:"verified_count"`
	FirstSeq        uint64           `json:"first_seq,omitempty"`
	LastSeq         uint64           `json:"last_seq,omitempty"`
	HeadDigest      string           `json:"head_digest,omitempty"`
	ExpectedHead    string           `json:"expected_head,omitempty"`
	HeadMatched     *bool            `json:"head_matched,omitempty"`
	PinAuthorID     string           `json:"pin_author_id,omitempty"`
	AuthorIDs       []string         `json:"author_ids,omitempty"`
	Components      []string         `json:"components,omitempty"`
	FirstObservedAt string           `json:"first_observed_at,omitempty"`
	LastObservedAt  string           `json:"last_observed_at,omitempty"`
	Events          []InspectedEvent `json:"events,omitempty"`
}

// ShortHeadDigest returns the first 12 characters of HeadDigest.
func (s *EventChainSummary) ShortHeadDigest() string {
	if s == nil {
		return ""
	}
	return shortHex12(s.HeadDigest)
}

// ShortExpectedHead returns the first 12 characters of ExpectedHead.
func (s *EventChainSummary) ShortExpectedHead() string {
	if s == nil {
		return ""
	}
	return shortHex12(s.ExpectedHead)
}

// HeadMatchedLabel returns "matched", "mismatch", or "" when no expected head was pinned.
func (s *EventChainSummary) HeadMatchedLabel() string {
	if s == nil || s.HeadMatched == nil {
		return ""
	}
	if *s.HeadMatched {
		return "matched"
	}
	return "mismatch"
}

// InspectEventChain inspects result for optional nexum/event/v1 signed event-chain
// metadata (under result.event_chain or a nexum/event/v1-typed result.events array).
// Returns nil when no event-chain metadata is present.
func InspectEventChain(result map[string]any) *EventChainSummary {
	if len(result) == 0 {
		return nil
	}
	raw, sourceKey, found := locateEventChainValue(result)
	if !found {
		return nil
	}

	summary := &EventChainSummary{
		Schema:    EventSchema,
		SourceKey: sourceKey,
		Status:    EventChainInvalid,
	}

	rawItems, pinAuthorID, expectedHead, err := unpackEventChainContainer(raw)
	if err != nil {
		summary.Error = err.Error()
		return summary
	}
	summary.PinAuthorID = pinAuthorID
	summary.ExpectedHead = expectedHead

	if len(rawItems) == 0 {
		if expectedHead != "" {
			mismatch := false
			summary.HeadMatched = &mismatch
			summary.Error = fmt.Sprintf("event chain is empty but expected_head %s was pinned", shortHex12(expectedHead))
			return summary
		}
		summary.Status = EventChainEmpty
		return summary
	}
	if len(rawItems) > EventMaxChainLen {
		summary.EventCount = len(rawItems)
		summary.Error = fmt.Sprintf("event chain length %d exceeds maximum allowed %d", len(rawItems), EventMaxChainLen)
		return summary
	}

	var (
		prevSeq     uint64
		prevDigest  string
		prevDecoded bool
		seenDigests = make(map[string]struct{}, len(rawItems))
		authorSet   = make(map[string]struct{})
		compSet     = make(map[string]struct{})
		minObsMs    int64
		maxObsMs    int64
		hasObs      bool
		firstErr    string
		allValid    = true
		events      = make([]InspectedEvent, 0, len(rawItems))
	)

	for i, item := range rawItems {
		env, decErr := decodeStrictEventEnvelope(item)
		if decErr != nil {
			allValid = false
			prevDecoded = false
			// A malformed entry has no digest; never let an earlier event's digest
			// stand in as the chain head or as the next event's expected link.
			prevDigest = ""
			if firstErr == "" {
				firstErr = fmt.Sprintf("event: chain[%d]: %v", i, decErr)
			}
			events = append(events, InspectedEvent{
				Index:    i,
				Verified: false,
				Error:    decErr.Error(),
			})
			continue
		}

		authorID := ""
		if len(env.Author.Signing) > 0 || len(env.Author.Encryption) > 0 {
			authorID = env.Author.ID()
			authorSet[authorID] = struct{}{}
		}
		if env.Record.Component != "" {
			compSet[env.Record.Component] = struct{}{}
		}
		obsStr := ""
		if env.Record.ObservedAtUnixMs > 0 {
			obsStr = time.UnixMilli(env.Record.ObservedAtUnixMs).UTC().Format(time.RFC3339)
			if !hasObs || env.Record.ObservedAtUnixMs < minObsMs {
				minObsMs = env.Record.ObservedAtUnixMs
			}
			if !hasObs || env.Record.ObservedAtUnixMs > maxObsMs {
				maxObsMs = env.Record.ObservedAtUnixMs
			}
			hasObs = true
		}

		digest, digErr := env.Digest()
		evErr := env.Verify()
		if evErr == nil && pinAuthorID != "" && subtle.ConstantTimeCompare([]byte(authorID), []byte(pinAuthorID)) != 1 {
			evErr = errors.New("author mismatch against pin_author_id")
		}
		if evErr == nil {
			if i == 0 {
				if env.Record.Seq == 0 {
					evErr = errors.New("seq must be >= 1")
				} else if (env.Record.PrevDigest != "" || env.Record.Seq == 1) && env.Record.PrevDigest != EventGenesisPrev {
					evErr = errors.New("prev_digest must be genesis")
				}
			} else if !prevDecoded {
				evErr = errors.New("preceding event failed to decode")
			} else {
				if prevSeq == math.MaxUint64 {
					evErr = fmt.Errorf("seq overflow after %d", prevSeq)
				} else if env.Record.Seq != prevSeq+1 {
					evErr = fmt.Errorf("non-sequential seq %d (want %d)", env.Record.Seq, prevSeq+1)
				} else if subtle.ConstantTimeCompare([]byte(env.Record.PrevDigest), []byte(prevDigest)) != 1 {
					evErr = errors.New("prev_digest mismatch")
				}
			}
		}
		if evErr == nil && digErr != nil {
			evErr = digErr
		}
		if evErr == nil {
			if _, dup := seenDigests[digest]; dup {
				evErr = errors.New("duplicate envelope digest")
			} else {
				seenDigests[digest] = struct{}{}
			}
		}

		ie := InspectedEvent{
			Index:            i,
			Seq:              env.Record.Seq,
			Component:        env.Record.Component,
			Kind:             env.Record.Kind,
			Action:           env.Record.Action,
			Outcome:          env.Record.Outcome,
			CodifyTarget:     env.Record.CodifyTarget,
			Origin:           env.Record.Origin,
			AuthorID:         authorID,
			ObservedAt:       obsStr,
			ObservedAtUnixMs: env.Record.ObservedAtUnixMs,
			SubjectDigest:    env.Record.SubjectDigest,
			PrevDigest:       env.Record.PrevDigest,
			Digest:           digest,
			Verified:         evErr == nil,
			attrs:            env.Record.Attrs,
			metrics:          env.Record.Metrics,
		}
		if evErr != nil {
			ie.Error = evErr.Error()
			allValid = false
			if firstErr == "" {
				firstErr = fmt.Sprintf("event: chain[%d]: %v", i, evErr)
			}
		} else {
			summary.VerifiedCount++
		}

		if i == 0 {
			summary.FirstSeq = env.Record.Seq
		}
		summary.LastSeq = env.Record.Seq
		prevSeq = env.Record.Seq
		prevDigest = digest
		prevDecoded = true
		events = append(events, ie)
	}

	summary.EventCount = len(events)
	summary.Events = events
	if prevDecoded {
		summary.HeadDigest = prevDigest
	}
	summary.AuthorIDs = sortedKeys(authorSet)
	summary.Components = sortedKeys(compSet)
	if hasObs {
		summary.FirstObservedAt = time.UnixMilli(minObsMs).UTC().Format(time.RFC3339)
		summary.LastObservedAt = time.UnixMilli(maxObsMs).UTC().Format(time.RFC3339)
	}

	if expectedHead != "" {
		matched := allValid && subtle.ConstantTimeCompare([]byte(prevDigest), []byte(expectedHead)) == 1
		summary.HeadMatched = &matched
		if !matched && firstErr == "" {
			firstErr = fmt.Sprintf("event chain head digest mismatch: got %s, want %s", shortHex12(prevDigest), shortHex12(expectedHead))
		}
		if !matched {
			allValid = false
		}
	}

	if allValid {
		summary.Status = EventChainVerified
	} else {
		summary.Status = EventChainInvalid
		summary.Error = firstErr
	}
	return summary
}

func locateEventChainValue(result map[string]any) (any, string, bool) {
	if raw, ok := result["event_chain"]; ok {
		return raw, "event_chain", true
	}
	if raw, ok := result["events"]; ok {
		arr, isArr := raw.([]any)
		if isArr && len(arr) > 0 {
			for _, elem := range arr {
				if obj, isObj := elem.(map[string]any); isObj {
					if schema, ok := obj["schema"].(string); ok && schema == EventSchema {
						return raw, "events", true
					}
				}
			}
		}
	}
	return nil, "", false
}

func unpackEventChainContainer(raw any) ([]any, string, string, error) {
	switch typed := raw.(type) {
	case []any:
		return typed, "", "", nil
	case map[string]any:
		var (
			pinAuthor    string
			expectedHead string
			items        []any
			hasItems     bool
		)
		for k, v := range typed {
			switch k {
			case "schema":
				s, ok := v.(string)
				if !ok || s != EventSchema {
					return nil, "", "", fmt.Errorf("event_chain.schema must be %q", EventSchema)
				}
			case "pin_author_id", "author_id":
				s, ok := v.(string)
				if !ok {
					return nil, "", "", fmt.Errorf("event_chain.%s must be a string", k)
				}
				s = strings.TrimSpace(s)
				if s != "" && !isLowerHex64(s) {
					return nil, "", "", fmt.Errorf("event_chain.%s must be a 64-character lowercase hex digest", k)
				}
				if pinAuthor != "" && s != "" && pinAuthor != s {
					return nil, "", "", errors.New("conflicting author pin fields in event_chain")
				}
				if s != "" {
					pinAuthor = s
				}
			case "expected_head", "head_digest":
				s, ok := v.(string)
				if !ok {
					return nil, "", "", fmt.Errorf("event_chain.%s must be a string", k)
				}
				s = strings.TrimSpace(s)
				if s != "" && !isLowerHex64(s) {
					return nil, "", "", fmt.Errorf("event_chain.%s must be a 64-character lowercase hex digest", k)
				}
				if expectedHead != "" && s != "" && expectedHead != s {
					return nil, "", "", errors.New("conflicting expected head fields in event_chain")
				}
				if s != "" {
					expectedHead = s
				}
			case "events", "envelopes":
				if hasItems {
					return nil, "", "", errors.New("event_chain must specify only one of events or envelopes")
				}
				arr, ok := v.([]any)
				if !ok {
					return nil, "", "", fmt.Errorf("event_chain.%s must be a JSON array", k)
				}
				items = arr
				hasItems = true
			default:
				return nil, "", "", fmt.Errorf("event_chain contains unknown field %q", k)
			}
		}
		if !hasItems {
			return nil, "", "", errors.New("event_chain object must contain an events or envelopes array")
		}
		return items, pinAuthor, expectedHead, nil
	default:
		return nil, "", "", errors.New("event_chain must be a JSON array or object")
	}
}

func decodeStrictEventEnvelope(item any) (EventEnvelope, error) {
	if _, ok := item.(map[string]any); !ok {
		return EventEnvelope{}, errors.New("event envelope must be a JSON object")
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return EventEnvelope{}, fmt.Errorf("marshal envelope item: %w", err)
	}
	if len(raw) > EventMaxEnvelopeBytes {
		return EventEnvelope{}, fmt.Errorf("envelope exceeds %d bytes (%d)", EventMaxEnvelopeBytes, len(raw))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env EventEnvelope
	if err := dec.Decode(&env); err != nil {
		return EventEnvelope{}, fmt.Errorf("decode envelope: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return EventEnvelope{}, errors.New("trailing data after event envelope")
	}
	return env, nil
}

// ActionExpiryStatus classifies the evaluation outcome of an action's expiry and integrity pins.
type ActionExpiryStatus string

const (
	ActionExpiryActive  ActionExpiryStatus = "active"
	ActionExpiryExpired ActionExpiryStatus = "expired"
	ActionExpiryChanged ActionExpiryStatus = "changed"
	ActionExpiryInvalid ActionExpiryStatus = "invalid"
)

// ActionExpiryItem records one evaluated action-expiry / approval-pin record.
type ActionExpiryItem struct {
	Action            string             `json:"action"`
	Source            string             `json:"source"`
	Status            ActionExpiryStatus `json:"status"`
	ExpiresAt         string             `json:"expires_at,omitempty"`
	RemainingSeconds  *int64             `json:"remaining_seconds,omitempty"`
	ExpiresAtHeight   uint64             `json:"expires_at_height,omitempty"`
	CurrentHeight     uint64             `json:"current_height,omitempty"`
	InspectedDigest   string             `json:"inspected_digest,omitempty"`
	ApprovedDigest    string             `json:"approved_digest,omitempty"`
	Expired           bool               `json:"expired"`
	Changed           bool               `json:"changed"`
	FromVerifiedEvent bool               `json:"from_verified_event,omitempty"`
	Detail            string             `json:"detail"`
}

// ActionExpirySummary aggregates all action-expiry records found in a report.
type ActionExpirySummary struct {
	EvaluatedAt string             `json:"evaluated_at"`
	Total       int                `json:"total"`
	Active      int                `json:"active"`
	Expired     int                `json:"expired"`
	Changed     int                `json:"changed"`
	Invalid     int                `json:"invalid"`
	Items       []ActionExpiryItem `json:"items"`
}

// HasAlert reports whether any inspected action is expired, changed, or invalid.
func (s *ActionExpirySummary) HasAlert() bool {
	if s == nil {
		return false
	}
	return s.Expired > 0 || s.Changed > 0 || s.Invalid > 0
}

// InspectActionExpiry extracts and evaluates optional action-expiry and
// inspection-vs-approval digest pin metadata from result and any embedded
// nexum/event/v1 chain at explicit timestamp now. Returns nil when none is present.
func InspectActionExpiry(result map[string]any, chain *EventChainSummary, now time.Time) *ActionExpirySummary {
	nowUTC := now.UTC()
	var items []ActionExpiryItem

	appendItem := func(item ActionExpiryItem) {
		if len(items) < ActionExpiryMaxItems {
			items = append(items, item)
		}
	}

	if len(result) > 0 {
		if raw, ok := result["action_expiry"]; ok {
			switch typed := raw.(type) {
			case map[string]any:
				appendItem(evaluateActionExpiryObject(typed, "result.action_expiry", nowUTC))
			case []any:
				for i, elem := range typed {
					if len(items) >= ActionExpiryMaxItems {
						break
					}
					src := fmt.Sprintf("result.action_expiry[%d]", i)
					if obj, ok := elem.(map[string]any); ok {
						appendItem(evaluateActionExpiryObject(obj, src, nowUTC))
					} else {
						appendItem(invalidActionItem(src, src, "action_expiry entry must be a JSON object"))
					}
				}
			default:
				appendItem(invalidActionItem("action_expiry", "result.action_expiry", "result.action_expiry must be a JSON object or array"))
			}
		}

		if raw, ok := result["action_expiries"]; ok {
			arr, ok := raw.([]any)
			if !ok {
				appendItem(invalidActionItem("action_expiries", "result.action_expiries", "result.action_expiries must be a JSON array"))
			} else {
				for i, elem := range arr {
					if len(items) >= ActionExpiryMaxItems {
						break
					}
					src := fmt.Sprintf("result.action_expiries[%d]", i)
					if obj, ok := elem.(map[string]any); ok {
						appendItem(evaluateActionExpiryObject(obj, src, nowUTC))
					} else {
						appendItem(invalidActionItem(src, src, "action_expiries entry must be a JSON object"))
					}
				}
			}
		}

		if raw, ok := result["actions"]; ok {
			if arr, ok := raw.([]any); ok {
				for i, elem := range arr {
					if len(items) >= ActionExpiryMaxItems {
						break
					}
					if obj, ok := elem.(map[string]any); ok && hasActionExpiryKeys(obj) {
						appendItem(evaluateActionExpiryObject(obj, fmt.Sprintf("result.actions[%d]", i), nowUTC))
					}
				}
			}
		}

		if hasActionExpiryKeys(result) {
			appendItem(evaluateActionExpiryObject(result, "result", nowUTC))
		}
	}

	if chain != nil {
		chainVerified := chain.Status == EventChainVerified
		for _, ev := range chain.Events {
			if len(items) >= ActionExpiryMaxItems {
				break
			}
			if item, ok := evaluateEventActionExpiry(ev, chainVerified && ev.Verified, nowUTC); ok {
				appendItem(item)
			}
		}
	}

	if len(items) == 0 {
		return nil
	}

	summary := &ActionExpirySummary{
		EvaluatedAt: nowUTC.Format(time.RFC3339),
		Total:       len(items),
		Items:       items,
	}
	for _, item := range items {
		switch item.Status {
		case ActionExpiryActive:
			summary.Active++
		case ActionExpiryExpired:
			summary.Expired++
		case ActionExpiryChanged:
			summary.Changed++
		case ActionExpiryInvalid:
			summary.Invalid++
		}
	}
	return summary
}

func hasActionExpiryKeys(m map[string]any) bool {
	for _, k := range []string{"expires_at", "expires_at_unix_ms", "expires_at_height", "inspected_digest", "approved_digest"} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func evaluateActionExpiryObject(obj map[string]any, source string, nowUTC time.Time) ActionExpiryItem {
	label := extractActionLabel(obj, source)
	item := ActionExpiryItem{
		Action: label,
		Source: source,
		Status: ActionExpiryActive,
	}

	var (
		hasExpiryRule bool
		details       []string
	)

	// Time-based RFC3339 expiry.
	if raw, ok := obj["expires_at"]; ok {
		hasExpiryRule = true
		s, ok := raw.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return invalidActionItem(label, source, "expires_at must be a non-empty RFC3339 timestamp string")
		}
		parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
		if err != nil {
			return invalidActionItem(label, source, fmt.Sprintf("invalid expires_at timestamp %q: %v", s, err))
		}
		expUTC := parsed.UTC()
		item.ExpiresAt = expUTC.Format(time.RFC3339)
		rem := int64(math.Floor(expUTC.Sub(nowUTC).Seconds()))
		item.RemainingSeconds = &rem
		if !nowUTC.Before(expUTC) {
			item.Expired = true
			details = append(details, fmt.Sprintf("expired at %s", item.ExpiresAt))
		} else {
			details = append(details, fmt.Sprintf("expires at %s (%ds remaining)", item.ExpiresAt, rem))
		}
	}

	// Time-based Unix millisecond expiry.
	if raw, ok := obj["expires_at_unix_ms"]; ok {
		hasExpiryRule = true
		ms, err := parseJSONInt64(raw)
		if err != nil || ms <= 0 {
			return invalidActionItem(label, source, "expires_at_unix_ms must be a positive integer")
		}
		expUTC := time.UnixMilli(ms).UTC()
		if item.ExpiresAt != "" && item.ExpiresAt != expUTC.Format(time.RFC3339) {
			return invalidActionItem(label, source, "conflicting expires_at and expires_at_unix_ms values")
		}
		item.ExpiresAt = expUTC.Format(time.RFC3339)
		rem := int64(math.Floor(expUTC.Sub(nowUTC).Seconds()))
		item.RemainingSeconds = &rem
		if !nowUTC.Before(expUTC) {
			item.Expired = true
			details = append(details, fmt.Sprintf("expired at %s", item.ExpiresAt))
		} else if len(details) == 0 {
			details = append(details, fmt.Sprintf("expires at %s (%ds remaining)", item.ExpiresAt, rem))
		}
	}

	// Height-based logical expiry (Nexum Accord/RoleGrant heights).
	if raw, ok := obj["expires_at_height"]; ok {
		hasExpiryRule = true
		expH, err := parseJSONUint64(raw)
		if err != nil || expH == 0 {
			return invalidActionItem(label, source, "expires_at_height must be a positive integer")
		}
		item.ExpiresAtHeight = expH
		if rawCur, hasCur := obj["current_height"]; hasCur {
			curH, err := parseJSONUint64(rawCur)
			if err != nil {
				return invalidActionItem(label, source, "current_height must be a non-negative integer")
			}
			item.CurrentHeight = curH
			if curH >= expH {
				item.Expired = true
				details = append(details, fmt.Sprintf("expired at height %d (current height %d)", expH, curH))
			} else {
				details = append(details, fmt.Sprintf("active until height %d (current height %d)", expH, curH))
			}
		} else {
			details = append(details, fmt.Sprintf("expires at height %d", expH))
		}
	}

	// Inspection vs approval digest drift detection.
	inspected, hasInsp, err := parseOptionalDigestField(obj, "inspected_digest")
	if err != nil {
		return invalidActionItem(label, source, err.Error())
	}
	approved, hasAppr, err := parseOptionalDigestField(obj, "approved_digest")
	if err != nil {
		return invalidActionItem(label, source, err.Error())
	}
	if !hasAppr {
		approved, hasAppr, err = parseOptionalDigestField(obj, "current_digest")
		if err != nil {
			return invalidActionItem(label, source, err.Error())
		}
	}
	if hasInsp {
		hasExpiryRule = true
		item.InspectedDigest = inspected
	}
	if hasAppr {
		hasExpiryRule = true
		item.ApprovedDigest = approved
	}
	if hasInsp && hasAppr {
		if subtle.ConstantTimeCompare([]byte(inspected), []byte(approved)) != 1 {
			item.Changed = true
			details = append(details, fmt.Sprintf("subject digest changed between inspection (%s) and approval (%s)", shortHex12(inspected), shortHex12(approved)))
		} else {
			details = append(details, fmt.Sprintf("digest pin matched (%s)", shortHex12(inspected)))
		}
	}

	if !hasExpiryRule {
		return invalidActionItem(label, source, "action_expiry object has no recognized expiry or digest pin fields")
	}

	switch {
	case item.Changed:
		item.Status = ActionExpiryChanged
	case item.Expired:
		item.Status = ActionExpiryExpired
	default:
		item.Status = ActionExpiryActive
	}
	item.Detail = strings.Join(details, "; ")
	return item
}

func evaluateEventActionExpiry(ev InspectedEvent, fromVerified bool, nowUTC time.Time) (ActionExpiryItem, bool) {
	if len(ev.attrs) == 0 && len(ev.metrics) == 0 {
		return ActionExpiryItem{}, false
	}

	obj := make(map[string]any)
	found := false

	if v, ok := ev.attrs["expires_at"]; ok {
		obj["expires_at"] = v
		found = true
	} else if v, ok := ev.attrs["action_expires_at"]; ok {
		obj["expires_at"] = v
		found = true
	}

	if v, ok := ev.metrics["expires_at_unix_ms"]; ok {
		obj["expires_at_unix_ms"] = json.Number(strconv.FormatInt(v, 10))
		found = true
	} else if v, ok := ev.metrics["action_expires_at_unix_ms"]; ok {
		obj["expires_at_unix_ms"] = json.Number(strconv.FormatInt(v, 10))
		found = true
	} else if ttlMs, ok := ev.metrics["ttl_ms"]; ok {
		if ev.ObservedAtUnixMs > 0 && ttlMs > 0 && ttlMs <= math.MaxInt64-ev.ObservedAtUnixMs {
			obj["expires_at_unix_ms"] = json.Number(strconv.FormatInt(ev.ObservedAtUnixMs+ttlMs, 10))
		} else {
			obj["expires_at_unix_ms"] = json.Number("-1") // force invalid fail-closed
		}
		found = true
	}

	if v, ok := ev.metrics["expires_at_height"]; ok {
		obj["expires_at_height"] = json.Number(strconv.FormatInt(v, 10))
		found = true
	}
	if v, ok := ev.metrics["current_height"]; ok {
		obj["current_height"] = json.Number(strconv.FormatInt(v, 10))
	}

	if v, ok := ev.attrs["inspected_digest"]; ok {
		obj["inspected_digest"] = v
		found = true
		if appr, ok := ev.attrs["approved_digest"]; ok {
			obj["approved_digest"] = appr
		} else if ev.SubjectDigest != "" {
			obj["approved_digest"] = ev.SubjectDigest
		}
	}

	if !found {
		return ActionExpiryItem{}, false
	}

	label := ev.Action
	if ev.Component != "" && ev.Action != "" {
		label = ev.Component + "/" + ev.Action
	}
	if idAttr := strings.TrimSpace(ev.attrs["action_id"]); idAttr != "" {
		label = idAttr
	}
	obj["action"] = label

	src := fmt.Sprintf("event_chain[%d] (seq %d)", ev.Index, ev.Seq)
	item := evaluateActionExpiryObject(obj, src, nowUTC)
	item.FromVerifiedEvent = fromVerified
	return item, true
}

func extractActionLabel(obj map[string]any, fallback string) string {
	for _, key := range []string{"action_id", "action", "task_id", "id", "name"} {
		if s, ok := obj[key].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return fallback
}

func invalidActionItem(action, source, detail string) ActionExpiryItem {
	return ActionExpiryItem{
		Action: action,
		Source: source,
		Status: ActionExpiryInvalid,
		Detail: detail,
	}
}

func parseOptionalDigestField(obj map[string]any, key string) (string, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return "", false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("%s must be a 64-character lowercase hex digest string", key)
	}
	s = strings.TrimSpace(s)
	if !isLowerHex64(s) {
		return "", false, fmt.Errorf("%s must be a 64-character lowercase hex digest", key)
	}
	return s, true, nil
}

func parseJSONInt64(v any) (int64, error) {
	switch n := v.(type) {
	case json.Number:
		return strconv.ParseInt(n.String(), 10, 64)
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || math.Abs(n) > float64(1<<53) {
			return 0, errors.New("not an exactly representable integer")
		}
		return int64(n), nil
	default:
		return 0, errors.New("expected integer")
	}
}

func parseJSONUint64(v any) (uint64, error) {
	switch n := v.(type) {
	case json.Number:
		return strconv.ParseUint(n.String(), 10, 64)
	case uint64:
		return n, nil
	case float64:
		// encoding/json decodes numbers into float64 for map[string]any callers;
		// accept only exactly representable non-negative integers.
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || math.Trunc(n) != n || n > float64(1<<53) {
			return 0, errors.New("not a non-negative integer")
		}
		return uint64(n), nil
	case int64:
		if n < 0 {
			return 0, errors.New("negative integer")
		}
		return uint64(n), nil
	case int:
		if n < 0 {
			return 0, errors.New("negative integer")
		}
		return uint64(n), nil
	default:
		return 0, errors.New("expected non-negative integer")
	}
}

func isEventToken(s string) bool {
	if len(s) == 0 || len(s) > EventMaxTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isLowerAlnum := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if i == 0 {
			if !isLowerAlnum {
				return false
			}
			continue
		}
		if !isLowerAlnum && b != '_' && b != '.' && b != ':' && b != '/' && b != '-' {
			return false
		}
	}
	return true
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func shortHex12(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
