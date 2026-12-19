package grant

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/WillBeebe/catena-kit/portus"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	storeFormatVersion = 1
	// DefaultMaxGrants bounds stored active grants before evicting the oldest entries.
	DefaultMaxGrants  = 1024
	maxStoreFileBytes = 16 << 20
)

// StoreOptions configures a durable 0600 atomic GrantStore.
type StoreOptions struct {
	// TrustedIssuers optionally pins the issuer public keys allowed into and
	// reloaded from the store. When non-empty, Put and OpenStore verify Ed25519
	// signatures against this set.
	TrustedIssuers []nex.Public
	// MaxGrants caps the number of concurrently stored active grants (default DefaultMaxGrants).
	MaxGrants int
	// Now optionally overrides wall-clock time for expiry checks in tests.
	Now func() time.Time
}

type storeSnapshot struct {
	Version            int               `json:"version"`
	MinLeaseGeneration map[string]uint64 `json:"min_lease_generation,omitempty"`
	RevokedFences      []string          `json:"revoked_fences,omitempty"`
	Grants             []SignedGrant     `json:"grants"`
}

// GrantStore durably persists issued SignedGrants, per-task lease-generation
// watermarks, and revoked fence tokens in a private 0600 JSON file using atomic
// temp-write + fsync + rename + dir-fsync replacement.
type GrantStore struct {
	mu      sync.RWMutex
	dir     string
	base    string
	path    string
	max     int
	nowFn   func() time.Time
	issuers map[string]nex.Public

	minGen        map[string]uint64
	revokedFences map[string]struct{}
	grants        map[Key]SignedGrant
}

// OpenStore opens or initializes a durable 0600 GrantStore at path inside a
// private (0700) symlink-free parent directory. Existing files are verified to
// be regular, caller-owned, strictly 0600, and schema-valid.
func OpenStore(path string, opts StoreOptions) (*GrantStore, error) {
	if err := portus.ValidateDestFilePath(path); err != nil {
		return nil, fmt.Errorf("portus/grant: invalid store path: %w", err)
	}
	realDir, err := portus.EnsurePrivateDirNoSymlink(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("portus/grant: prepare store dir: %w", err)
	}
	base := filepath.Base(path)
	fullPath := filepath.Join(realDir, base)

	issuers := make(map[string]nex.Public, len(opts.TrustedIssuers))
	for _, pub := range opts.TrustedIssuers {
		if err := pub.Validate(); err != nil {
			return nil, fmt.Errorf("portus/grant: invalid trusted issuer: %w", err)
		}
		issuers[pub.ID()] = pub
	}
	maxGrants := opts.MaxGrants
	if maxGrants <= 0 {
		maxGrants = DefaultMaxGrants
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	s := &GrantStore{
		dir:           realDir,
		base:          base,
		path:          fullPath,
		max:           maxGrants,
		nowFn:         nowFn,
		issuers:       issuers,
		minGen:        make(map[string]uint64),
		revokedFences: make(map[string]struct{}),
		grants:        make(map[Key]SignedGrant),
	}
	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path returns the canonical symlink-free filesystem path of the store file.
func (s *GrantStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *GrantStore) now() time.Time {
	return s.nowFn().UTC()
}

func (s *GrantStore) loadLocked() error {
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()

	if _, err := root.Lstat(s.base); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}

	f, err := openStoreReadOnly(root, s.base)
	if err != nil {
		return fmt.Errorf("portus/grant: open store: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	entry, err := root.Lstat(s.base)
	if err != nil || !os.SameFile(info, entry) || !info.Mode().IsRegular() {
		return errors.New("portus/grant: store file must be a regular non-symlink file")
	}
	if err := verifyStoreOwnerAndMode(info); err != nil {
		return err
	}
	if info.Size() > maxStoreFileBytes {
		return fmt.Errorf("portus/grant: store file exceeds max size %d", maxStoreFileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxStoreFileBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxStoreFileBytes {
		return fmt.Errorf("portus/grant: store file exceeds max size %d", maxStoreFileBytes)
	}

	var snap storeSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("portus/grant: decode store: %w", err)
	}
	if snap.Version != storeFormatVersion {
		return fmt.Errorf("portus/grant: unsupported store version %d", snap.Version)
	}
	for k, v := range snap.MinLeaseGeneration {
		if v > 0 {
			s.minGen[k] = v
		}
	}
	for _, fence := range snap.RevokedFences {
		if fence != "" {
			s.revokedFences[fence] = struct{}{}
		}
	}
	now := s.now()
	for _, sg := range snap.Grants {
		sg = sg.Clone()
		if err := sg.Grant.Validate(); err != nil {
			return fmt.Errorf("portus/grant: corrupt grant in store: %w", err)
		}
		if len(s.issuers) > 0 {
			pub, ok := s.issuers[sg.IssuerID]
			if !ok {
				return fmt.Errorf("%w: untrusted issuer %q in store", ErrInvalidSignature, sg.IssuerID)
			}
			// Verify signature even if expired so tampering on disk is detected fail-closed,
			// then skip expired grants below.
			if err := Verify(sg, pub, sg.ExpiresAt.Add(-time.Nanosecond)); err != nil {
				return fmt.Errorf("portus/grant: corrupt signature in store: %w", err)
			}
		}
		if !now.Before(sg.ExpiresAt) {
			continue
		}
		if minG := s.minGen[taskScopeKey(sg.SwarmID, sg.TaskName)]; minG > 0 && sg.LeaseGeneration < minG {
			continue
		}
		if _, revoked := s.revokedFences[sg.FenceToken]; revoked {
			continue
		}
		s.grants[sg.Key()] = sg
	}
	return nil
}

func (s *GrantStore) saveLocked() error {
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()

	snap := storeSnapshot{
		Version: storeFormatVersion,
		Grants:  make([]SignedGrant, 0, len(s.grants)),
	}
	if len(s.minGen) > 0 {
		snap.MinLeaseGeneration = make(map[string]uint64, len(s.minGen))
		for k, v := range s.minGen {
			snap.MinLeaseGeneration[k] = v
		}
	}
	if len(s.revokedFences) > 0 {
		snap.RevokedFences = make([]string, 0, len(s.revokedFences))
		for f := range s.revokedFences {
			snap.RevokedFences = append(snap.RevokedFences, f)
		}
		sort.Strings(snap.RevokedFences)
	}
	for _, g := range s.grants {
		snap.Grants = append(snap.Grants, g.Clone())
	}
	sort.Slice(snap.Grants, func(i, j int) bool {
		a, b := snap.Grants[i], snap.Grants[j]
		if a.SwarmID != b.SwarmID {
			return a.SwarmID < b.SwarmID
		}
		if a.TaskName != b.TaskName {
			return a.TaskName < b.TaskName
		}
		if a.LeaseGeneration != b.LeaseGeneration {
			return a.LeaseGeneration < b.LeaseGeneration
		}
		if a.Peer != b.Peer {
			return a.Peer < b.Peer
		}
		if a.Slot != b.Slot {
			return a.Slot < b.Slot
		}
		if a.FenceToken != b.FenceToken {
			return a.FenceToken < b.FenceToken
		}
		return a.SHA256 < b.SHA256
	})

	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpName := ".grant-" + hex.EncodeToString(nonce[:]) + ".tmp"
	f, err := createStoreTemp(root, tmpName)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpName, s.base); err != nil {
		return err
	}
	cleanup = false
	return syncDir(s.dir)
}

// Put validates and durably stores sg. It rejects expired grants, grants whose
// lease generation has been evicted, grants with revoked fence tokens, and
// (when TrustedIssuers is configured) grants with untrusted or invalid signatures.
func (s *GrantStore) Put(sg SignedGrant) error {
	if s == nil {
		return errors.New("portus/grant: store is nil")
	}
	sg = sg.Clone()
	if err := sg.Grant.Validate(); err != nil {
		return err
	}
	if sg.IssuerID == "" || len(sg.Signature) == 0 {
		return fmt.Errorf("%w: unsigned grant", ErrInvalidSignature)
	}
	now := s.now()
	if !now.Before(sg.ExpiresAt) {
		return fmt.Errorf("%w: expired at %s", ErrExpired, sg.ExpiresAt.Format(time.RFC3339Nano))
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.issuers) > 0 {
		pub, ok := s.issuers[sg.IssuerID]
		if !ok {
			return fmt.Errorf("%w: untrusted issuer %q", ErrInvalidSignature, sg.IssuerID)
		}
		if err := Verify(sg, pub, now); err != nil {
			return err
		}
	}
	tKey := taskScopeKey(sg.SwarmID, sg.TaskName)
	if minG := s.minGen[tKey]; minG > 0 && sg.LeaseGeneration < minG {
		return fmt.Errorf("%w: lease generation %d < minimum %d", ErrLeaseEvicted, sg.LeaseGeneration, minG)
	}
	if _, revoked := s.revokedFences[sg.FenceToken]; revoked {
		return fmt.Errorf("%w: fence token revoked", ErrLeaseEvicted)
	}

	// Every in-memory mutation below is journaled in removed so a failed
	// saveLocked restores memory to exactly the pre-Put state, matching disk.
	var removed map[Key]SignedGrant
	remove := func(k Key) {
		if removed == nil {
			removed = make(map[Key]SignedGrant)
		}
		removed[k] = s.grants[k]
		delete(s.grants, k)
	}

	// Evict expired grants first before enforcing capacity.
	for k, existing := range s.grants {
		if !now.Before(existing.ExpiresAt) {
			remove(k)
		}
	}
	key := sg.Key()
	if _, exists := s.grants[key]; !exists && len(s.grants) >= s.max {
		var oldestKey Key
		var oldestExp time.Time
		first := true
		for k, existing := range s.grants {
			if first || existing.ExpiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = existing.ExpiresAt
				first = false
			}
		}
		if !first {
			remove(oldestKey)
		}
	}
	prev, hadPrev := s.grants[key]
	s.grants[key] = sg
	if err := s.saveLocked(); err != nil {
		if hadPrev {
			s.grants[key] = prev
		} else {
			delete(s.grants, key)
		}
		for k, g := range removed {
			s.grants[k] = g
		}
		return err
	}
	return nil
}

// Authorize verifies sg against issuerPub, checks that authenticatedPeer matches
// sg.Peer, enforces lease-generation watermarks and fence revocations, and
// confirms an exact matching active grant exists in the store.
func (s *GrantStore) Authorize(sg SignedGrant, authenticatedPeer string, issuerPub nex.Public, now time.Time) (SignedGrant, error) {
	if s == nil {
		return SignedGrant{}, errors.New("portus/grant: store is nil")
	}
	if now.IsZero() {
		now = s.now()
	}
	if err := Verify(sg, issuerPub, now); err != nil {
		return SignedGrant{}, err
	}
	if authenticatedPeer == "" || sg.Peer != authenticatedPeer {
		return SignedGrant{}, fmt.Errorf("%w: peer mismatch", ErrUnauthorized)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	tKey := taskScopeKey(sg.SwarmID, sg.TaskName)
	if minG := s.minGen[tKey]; minG > 0 && sg.LeaseGeneration < minG {
		return SignedGrant{}, fmt.Errorf("%w: lease generation %d < minimum %d", ErrLeaseEvicted, sg.LeaseGeneration, minG)
	}
	if _, revoked := s.revokedFences[sg.FenceToken]; revoked {
		return SignedGrant{}, fmt.Errorf("%w: fence token revoked", ErrLeaseEvicted)
	}
	stored, ok := s.grants[sg.Key()]
	if !ok {
		return SignedGrant{}, ErrGrantNotFound
	}
	if !signedGrantsEqual(stored, sg) {
		return SignedGrant{}, fmt.Errorf("%w: grant does not match stored authorization", ErrUnauthorized)
	}
	if !now.UTC().Before(stored.ExpiresAt.UTC()) {
		return SignedGrant{}, ErrExpired
	}
	return stored.Clone(), nil
}

// AuthorizeTrusted authorizes sg using the store's configured TrustedIssuers.
func (s *GrantStore) AuthorizeTrusted(sg SignedGrant, authenticatedPeer string, now time.Time) (SignedGrant, error) {
	if s == nil {
		return SignedGrant{}, errors.New("portus/grant: store is nil")
	}
	s.mu.RLock()
	pub, ok := s.issuers[sg.IssuerID]
	s.mu.RUnlock()
	if !ok {
		return SignedGrant{}, fmt.Errorf("%w: untrusted issuer %q", ErrInvalidSignature, sg.IssuerID)
	}
	return s.Authorize(sg, authenticatedPeer, pub, now)
}

// Lookup retrieves an active stored grant matching the exact key tuple while
// enforcing generation watermarks, fence revocations, and expiration.
func (s *GrantStore) Lookup(k Key, now time.Time) (SignedGrant, error) {
	if s == nil {
		return SignedGrant{}, errors.New("portus/grant: store is nil")
	}
	if now.IsZero() {
		now = s.now()
	}
	k.Slot = NormalizeSlot(k.Slot)

	s.mu.RLock()
	defer s.mu.RUnlock()

	tKey := taskScopeKey(k.SwarmID, k.TaskName)
	if minG := s.minGen[tKey]; minG > 0 && k.LeaseGeneration < minG {
		return SignedGrant{}, fmt.Errorf("%w: lease generation %d < minimum %d", ErrLeaseEvicted, k.LeaseGeneration, minG)
	}
	if _, revoked := s.revokedFences[k.FenceToken]; revoked {
		return SignedGrant{}, fmt.Errorf("%w: fence token revoked", ErrLeaseEvicted)
	}
	stored, ok := s.grants[k]
	if !ok {
		return SignedGrant{}, ErrGrantNotFound
	}
	if !now.UTC().Before(stored.ExpiresAt.UTC()) {
		return SignedGrant{}, ErrExpired
	}
	return stored.Clone(), nil
}

// EvictGeneration durably marks evictedGeneration (and all earlier generations)
// for (swarmID, taskName) as evicted, purging any matching stored grants.
func (s *GrantStore) EvictGeneration(swarmID, taskName string, evictedGeneration uint64) error {
	if evictedGeneration == 0 {
		return fmt.Errorf("%w: evictedGeneration must be >= 1", ErrInvalidGrant)
	}
	return s.AdvanceLeaseGeneration(swarmID, taskName, evictedGeneration+1)
}

// AdvanceLeaseGeneration durably advances the minimum accepted lease generation
// for (swarmID, taskName) to activeGeneration and purges all grants with a
// lower LeaseGeneration.
func (s *GrantStore) AdvanceLeaseGeneration(swarmID, taskName string, activeGeneration uint64) error {
	if s == nil {
		return errors.New("portus/grant: store is nil")
	}
	if err := validateToken("swarm_id", swarmID, maxScopeTokenLen, false); err != nil {
		return err
	}
	if err := validateToken("task_name", taskName, maxScopeTokenLen, false); err != nil {
		return err
	}
	if activeGeneration == 0 {
		return fmt.Errorf("%w: activeGeneration must be >= 1", ErrInvalidGrant)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tKey := taskScopeKey(swarmID, taskName)
	if s.minGen[tKey] >= activeGeneration {
		return nil
	}
	prevMin := s.minGen[tKey]
	var removed map[Key]SignedGrant
	s.minGen[tKey] = activeGeneration
	for k, g := range s.grants {
		if g.SwarmID == swarmID && g.TaskName == taskName && g.LeaseGeneration < activeGeneration {
			if removed == nil {
				removed = make(map[Key]SignedGrant)
			}
			removed[k] = g
			delete(s.grants, k)
		}
	}
	if err := s.saveLocked(); err != nil {
		if prevMin == 0 {
			delete(s.minGen, tKey)
		} else {
			s.minGen[tKey] = prevMin
		}
		for k, g := range removed {
			s.grants[k] = g
		}
		return err
	}
	return nil
}

// RevokeFence durably revokes fenceToken and purges any grants bound to it.
func (s *GrantStore) RevokeFence(fenceToken string) error {
	if s == nil {
		return errors.New("portus/grant: store is nil")
	}
	if err := validateToken("fence_token", fenceToken, maxFenceTokenLen, false); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.revokedFences[fenceToken]; exists {
		return nil
	}
	s.revokedFences[fenceToken] = struct{}{}
	var removed map[Key]SignedGrant
	for k, g := range s.grants {
		if g.FenceToken == fenceToken {
			if removed == nil {
				removed = make(map[Key]SignedGrant)
			}
			removed[k] = g
			delete(s.grants, k)
		}
	}
	if err := s.saveLocked(); err != nil {
		delete(s.revokedFences, fenceToken)
		for k, g := range removed {
			s.grants[k] = g
		}
		return err
	}
	return nil
}

// MinLeaseGeneration returns the current minimum accepted lease generation for
// (swarmID, taskName), or 0 if none has been recorded.
func (s *GrantStore) MinLeaseGeneration(swarmID, taskName string) uint64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.minGen[taskScopeKey(swarmID, taskName)]
}

// PruneExpired removes all expired grants as of now and persists the store if
// any entries were removed.
func (s *GrantStore) PruneExpired(now time.Time) (int, error) {
	if s == nil {
		return 0, errors.New("portus/grant: store is nil")
	}
	if now.IsZero() {
		now = s.now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var removed map[Key]SignedGrant
	for k, g := range s.grants {
		if !now.UTC().Before(g.ExpiresAt.UTC()) {
			if removed == nil {
				removed = make(map[Key]SignedGrant)
			}
			removed[k] = g
			delete(s.grants, k)
		}
	}
	if len(removed) == 0 {
		return 0, nil
	}
	if err := s.saveLocked(); err != nil {
		for k, g := range removed {
			s.grants[k] = g
		}
		return 0, err
	}
	return len(removed), nil
}

// List returns deep copies of all stored grants.
func (s *GrantStore) List() []SignedGrant {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SignedGrant, 0, len(s.grants))
	for _, g := range s.grants {
		out = append(out, g.Clone())
	}
	return out
}

// Count returns the number of currently stored grants.
func (s *GrantStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.grants)
}
