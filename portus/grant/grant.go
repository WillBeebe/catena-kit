// Package grant issues, verifies, and durably stores Ed25519-signed Portus v2
// transfer grants backed by github.com/WillBeebe/nexum/v3 identities.
//
// Each SignedGrant binds an exact artifact (SHA256, Size) to an authenticated
// peer, swarm/task/slot scope, Nexum lease generation, fence token, and UTC
// expiration timestamp.
package grant

import (
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/catena-kit/portus"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	// SignDomain namespaces Ed25519 SignedGrant signatures in nexum/v3.
	SignDomain = "portus/grant/v2"
	// DefaultSlot is the default artifact output slot name.
	DefaultSlot = "output"

	maxScopeTokenLen = 256
	maxPeerLen       = 256
	maxFenceTokenLen = 256
)

var (
	ErrInvalidGrant     = errors.New("portus/grant: invalid grant")
	ErrInvalidSignature = errors.New("portus/grant: invalid signature")
	ErrExpired          = errors.New("portus/grant: grant expired")
	ErrLeaseEvicted     = errors.New("portus/grant: lease generation or fence evicted")
	ErrUnauthorized     = errors.New("portus/grant: unauthorized grant")
	ErrGrantNotFound    = errors.New("portus/grant: grant not found")
)

// Grant binds a single artifact transfer authorization to its exact peer,
// swarm/task/slot scope, Nexum lease generation, fence token, content digest,
// exact byte size, and expiration time.
type Grant struct {
	Peer            string    `json:"peer"`
	SwarmID         string    `json:"swarm_id"`
	TaskName        string    `json:"task_name"`
	Slot            string    `json:"slot"`
	LeaseGeneration uint64    `json:"lease_generation"`
	FenceToken      string    `json:"fence_token"`
	SHA256          string    `json:"sha256"`
	Size            int64     `json:"size"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// SignedGrant carries a Grant along with its issuer's Nexum public ID and
// Ed25519 signature over the canonical representation.
type SignedGrant struct {
	Grant
	IssuerID  string `json:"issuer_id"`
	Signature []byte `json:"signature"`
}

// Scope constrains verification of a SignedGrant against expected caller context.
type Scope struct {
	Peer               string
	SwarmID            string
	TaskName           string
	Slot               string
	MinLeaseGeneration uint64
	FenceToken         string
	SHA256             string
	MaxSize            int64
}

// Key uniquely identifies a grant record inside a GrantStore.
type Key struct {
	Peer            string
	SwarmID         string
	TaskName        string
	Slot            string
	LeaseGeneration uint64
	FenceToken      string
	SHA256          string
}

type canonicalGrant struct {
	Peer              string `json:"peer"`
	SwarmID           string `json:"swarm_id"`
	TaskName          string `json:"task_name"`
	Slot              string `json:"slot"`
	LeaseGeneration   uint64 `json:"lease_generation"`
	FenceToken        string `json:"fence_token"`
	SHA256            string `json:"sha256"`
	Size              int64  `json:"size"`
	ExpiresAtUnixNano int64  `json:"expires_at_unix_nano"`
}

func (g Grant) canonical() canonicalGrant {
	return canonicalGrant{
		Peer:              g.Peer,
		SwarmID:           g.SwarmID,
		TaskName:          g.TaskName,
		Slot:              g.Slot,
		LeaseGeneration:   g.LeaseGeneration,
		FenceToken:        g.FenceToken,
		SHA256:            g.SHA256,
		Size:              g.Size,
		ExpiresAtUnixNano: g.ExpiresAt.UTC().UnixNano(),
	}
}

// Key returns the store lookup key for g.
func (g Grant) Key() Key {
	return Key{
		Peer:            g.Peer,
		SwarmID:         g.SwarmID,
		TaskName:        g.TaskName,
		Slot:            g.Slot,
		LeaseGeneration: g.LeaseGeneration,
		FenceToken:      g.FenceToken,
		SHA256:          g.SHA256,
	}
}

// Approval extracts the pinned content approval for portus.Transfer/Receive.
func (g Grant) Approval() portus.Approval {
	return portus.Approval{
		SHA256: g.SHA256,
		Size:   g.Size,
	}
}

// Clone returns an independent deep copy of sg.
func (sg SignedGrant) Clone() SignedGrant {
	out := sg
	out.ExpiresAt = sg.ExpiresAt.UTC().Round(0)
	out.Signature = slices.Clone(sg.Signature)
	return out
}

// NormalizeSlot returns DefaultSlot when slot is empty/whitespace.
func NormalizeSlot(slot string) string {
	s := strings.TrimSpace(slot)
	if s == "" {
		return DefaultSlot
	}
	return s
}

func validateToken(label, s string, maxLen int, allowSlash bool) error {
	if s == "" || len(s) > maxLen || strings.TrimSpace(s) != s {
		return fmt.Errorf("%w: invalid %s", ErrInvalidGrant, label)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8 in %s", ErrInvalidGrant, label)
	}
	if !allowSlash {
		if s == "." || s == ".." || strings.ContainsAny(s, `/\`+"\x00") || strings.Contains(s, "..") {
			return fmt.Errorf("%w: unsafe characters in %s", ErrInvalidGrant, label)
		}
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%w: control character in %s", ErrInvalidGrant, label)
		}
	}
	return nil
}

// Validate checks all structural invariants on g.
func (g Grant) Validate() error {
	if err := validateToken("peer", g.Peer, maxPeerLen, false); err != nil {
		return err
	}
	if err := validateToken("swarm_id", g.SwarmID, maxScopeTokenLen, false); err != nil {
		return err
	}
	if err := validateToken("task_name", g.TaskName, maxScopeTokenLen, false); err != nil {
		return err
	}
	if err := validateToken("slot", g.Slot, maxScopeTokenLen, false); err != nil {
		return err
	}
	if g.LeaseGeneration == 0 {
		return fmt.Errorf("%w: lease_generation must be >= 1", ErrInvalidGrant)
	}
	if err := validateToken("fence_token", g.FenceToken, maxFenceTokenLen, false); err != nil {
		return err
	}
	if !portus.IsStrictLowerHex64(g.SHA256) {
		return fmt.Errorf("%w: invalid sha256 %q", ErrInvalidGrant, g.SHA256)
	}
	if g.Size < 0 {
		return fmt.Errorf("%w: negative size %d", ErrInvalidGrant, g.Size)
	}
	if g.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: expires_at is required", ErrInvalidGrant)
	}
	return nil
}

// Sign validates g, normalizes Slot (defaulting empty to "output") and
// ExpiresAt (UTC without monotonic clock), and signs it with issuer's Ed25519
// signing key via nexum/v3.
func Sign(issuer nex.Identity, g Grant) (SignedGrant, error) {
	pub, err := issuer.Public()
	if err != nil || len(issuer.Signing) != ed25519.PrivateKeySize {
		return SignedGrant{}, fmt.Errorf("%w: invalid issuer identity", ErrInvalidGrant)
	}
	if g.Slot == "" {
		g.Slot = DefaultSlot
	}
	g.ExpiresAt = g.ExpiresAt.UTC().Round(0)
	if err := g.Validate(); err != nil {
		return SignedGrant{}, err
	}
	sig := nex.Sign(issuer, SignDomain, g.canonical())
	return SignedGrant{
		Grant:     g,
		IssuerID:  pub.ID(),
		Signature: sig,
	}, nil
}

// Verify checks sg's structure, issuer public key binding, expiration against
// now (defaulting to time.Now().UTC() when zero), and Ed25519 signature.
func Verify(sg SignedGrant, issuerPub nex.Public, now time.Time) error {
	if err := issuerPub.Validate(); err != nil || len(issuerPub.Signing) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid issuer public key", ErrInvalidSignature)
	}
	if sg.IssuerID == "" || sg.IssuerID != issuerPub.ID() {
		return fmt.Errorf("%w: issuer mismatch", ErrInvalidSignature)
	}
	if len(sg.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed signature length", ErrInvalidSignature)
	}
	if err := sg.Grant.Validate(); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !now.UTC().Before(sg.ExpiresAt.UTC()) {
		return fmt.Errorf("%w: expired at %s", ErrExpired, sg.ExpiresAt.UTC().Format(time.RFC3339Nano))
	}
	if err := nex.Verify(issuerPub, SignDomain, sg.Grant.canonical(), sg.Signature); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return nil
}

// VerifyForScope verifies sg cryptographically and enforces every non-zero
// constraint in scope.
func VerifyForScope(sg SignedGrant, issuerPub nex.Public, scope Scope, now time.Time) error {
	if err := Verify(sg, issuerPub, now); err != nil {
		return err
	}
	if scope.Peer != "" && sg.Peer != scope.Peer {
		return fmt.Errorf("%w: peer mismatch", ErrUnauthorized)
	}
	if scope.SwarmID != "" && sg.SwarmID != scope.SwarmID {
		return fmt.Errorf("%w: swarm_id mismatch", ErrUnauthorized)
	}
	if scope.TaskName != "" && sg.TaskName != scope.TaskName {
		return fmt.Errorf("%w: task_name mismatch", ErrUnauthorized)
	}
	if scope.Slot != "" && sg.Slot != NormalizeSlot(scope.Slot) {
		return fmt.Errorf("%w: slot mismatch", ErrUnauthorized)
	}
	if scope.MinLeaseGeneration > 0 && sg.LeaseGeneration < scope.MinLeaseGeneration {
		return fmt.Errorf("%w: lease generation %d < minimum %d", ErrLeaseEvicted, sg.LeaseGeneration, scope.MinLeaseGeneration)
	}
	if scope.FenceToken != "" && subtle.ConstantTimeCompare([]byte(sg.FenceToken), []byte(scope.FenceToken)) != 1 {
		return fmt.Errorf("%w: fence_token mismatch", ErrUnauthorized)
	}
	if scope.SHA256 != "" && !portus.DigestEqual(sg.SHA256, scope.SHA256) {
		return fmt.Errorf("%w: sha256 mismatch", ErrUnauthorized)
	}
	if scope.MaxSize > 0 && sg.Size > scope.MaxSize {
		return fmt.Errorf("%w: size %d exceeds max %d", ErrUnauthorized, sg.Size, scope.MaxSize)
	}
	return nil
}

func signedGrantsEqual(a, b SignedGrant) bool {
	return a.Peer == b.Peer &&
		a.SwarmID == b.SwarmID &&
		a.TaskName == b.TaskName &&
		a.Slot == b.Slot &&
		a.LeaseGeneration == b.LeaseGeneration &&
		subtle.ConstantTimeCompare([]byte(a.FenceToken), []byte(b.FenceToken)) == 1 &&
		portus.DigestEqual(a.SHA256, b.SHA256) &&
		a.Size == b.Size &&
		a.ExpiresAt.UTC().UnixNano() == b.ExpiresAt.UTC().UnixNano() &&
		a.IssuerID == b.IssuerID &&
		subtle.ConstantTimeCompare(a.Signature, b.Signature) == 1
}

func taskScopeKey(swarmID, taskName string) string {
	return swarmID + "\x00" + taskName
}
