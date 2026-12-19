//go:build darwin || linux

package grant

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

func mustIdentity(t *testing.T) (nex.Identity, nex.Public) {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Identity.Public: %v", err)
	}
	return id, pub
}

func sampleGrant(peer string, gen uint64, fence string, data []byte, exp time.Time) Grant {
	sum := sha256.Sum256(data)
	return Grant{
		Peer:            peer,
		SwarmID:         "swm-test-1",
		TaskName:        "build_artifact",
		Slot:            "output",
		LeaseGeneration: gen,
		FenceToken:      fence,
		SHA256:          hex.EncodeToString(sum[:]),
		Size:            int64(len(data)),
		ExpiresAt:       exp,
	}
}

func TestSignVerifyAndFieldTampering(t *testing.T) {
	issuerID, issuerPub := mustIdentity(t)
	_, otherPub := mustIdentity(t)
	now := time.Date(2026, 12, 18, 20, 0, 0, 123456789, time.FixedZone("PST", -8*3600))
	g := sampleGrant("peer-alpha", 1, "fence-001", []byte("signed payload"), now.Add(10*time.Minute))
	g.Slot = "" // default to "output"

	sg, err := Sign(issuerID, g)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sg.Slot != DefaultSlot {
		t.Fatalf("Slot = %q, want %q", sg.Slot, DefaultSlot)
	}
	if err := Verify(sg, issuerPub, now); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// JSON round-trip preserves signature validity across timezone/monotonic stripping.
	raw, err := json.Marshal(sg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var decoded SignedGrant
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if err := Verify(decoded, issuerPub, now); err != nil {
		t.Fatalf("Verify after JSON round-trip: %v", err)
	}

	// Wrong issuer key fails.
	if err := Verify(sg, otherPub, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong issuer err = %v, want ErrInvalidSignature", err)
	}

	// Expiry enforced strictly at and after ExpiresAt.
	if err := Verify(sg, issuerPub, sg.ExpiresAt); !errors.Is(err, ErrExpired) {
		t.Fatalf("at expiry err = %v, want ErrExpired", err)
	}
	if err := Verify(sg, issuerPub, sg.ExpiresAt.Add(time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("past expiry err = %v, want ErrExpired", err)
	}

	// Mutating ANY bound field invalidates the Ed25519 signature.
	mutations := []struct {
		name   string
		mutate func(*SignedGrant)
	}{
		{"peer", func(s *SignedGrant) { s.Peer = "peer-evil" }},
		{"swarm_id", func(s *SignedGrant) { s.SwarmID = "swm-other" }},
		{"task_name", func(s *SignedGrant) { s.TaskName = "other_task" }},
		{"slot", func(s *SignedGrant) { s.Slot = "other_slot" }},
		{"lease_generation", func(s *SignedGrant) { s.LeaseGeneration = 2 }},
		{"fence_token", func(s *SignedGrant) { s.FenceToken = "fence-002" }},
		{"sha256", func(s *SignedGrant) {
			sum := sha256.Sum256([]byte("other"))
			s.SHA256 = hex.EncodeToString(sum[:])
		}},
		{"size", func(s *SignedGrant) { s.Size++ }},
		{"expires_at", func(s *SignedGrant) { s.ExpiresAt = s.ExpiresAt.Add(time.Minute) }},
		{"signature_bit", func(s *SignedGrant) { s.Signature[0] ^= 0x01 }},
	}
	for _, tc := range mutations {
		t.Run("tamper_"+tc.name, func(t *testing.T) {
			cp := sg.Clone()
			tc.mutate(&cp)
			if err := Verify(cp, issuerPub, now); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("tampered %s err = %v, want ErrInvalidSignature", tc.name, err)
			}
		})
	}

	// VerifyForScope enforces scope constraints.
	if err := VerifyForScope(sg, issuerPub, Scope{
		Peer:               "peer-alpha",
		SwarmID:            "swm-test-1",
		TaskName:           "build_artifact",
		Slot:               "output",
		MinLeaseGeneration: 1,
		FenceToken:         "fence-001",
		SHA256:             sg.SHA256,
		MaxSize:            sg.Size,
	}, now); err != nil {
		t.Fatalf("VerifyForScope valid: %v", err)
	}
	if err := VerifyForScope(sg, issuerPub, Scope{MinLeaseGeneration: 2}, now); !errors.Is(err, ErrLeaseEvicted) {
		t.Fatalf("VerifyForScope old gen = %v, want ErrLeaseEvicted", err)
	}
	if err := VerifyForScope(sg, issuerPub, Scope{Peer: "peer-beta"}, now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("VerifyForScope wrong peer = %v, want ErrUnauthorized", err)
	}
}

func TestGrantStoreDurableReloadAndEviction(t *testing.T) {
	issuerID, issuerPub := mustIdentity(t)
	now := time.Date(2026, 12, 18, 21, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	storePath := filepath.Join(dir, "state", "grants.json")

	store, err := OpenStore(storePath, StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	sg1, err := Sign(issuerID, sampleGrant("peer-a", 1, "fence-1", []byte("gen1-artifact"), now.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(sg1); err != nil {
		t.Fatalf("Put(sg1): %v", err)
	}

	// Verify durable 0600 file and 0700 private directory permissions.
	st, err := os.Stat(store.Path())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode = %04o err=%v, want 0600", st.Mode().Perm(), err)
	}
	dirSt, err := os.Stat(filepath.Dir(store.Path()))
	if err != nil || dirSt.Mode().Perm() != 0o700 {
		t.Fatalf("store dir mode = %04o err=%v, want 0700", dirSt.Mode().Perm(), err)
	}

	// Simulate sender restart by reloading a brand-new GrantStore from disk.
	reloaded, err := OpenStore(storePath, StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenStore(reload): %v", err)
	}
	if _, err := reloaded.AuthorizeTrusted(sg1, "peer-a", now); err != nil {
		t.Fatalf("AuthorizeTrusted after reload: %v", err)
	}
	if _, err := reloaded.AuthorizeTrusted(sg1, "peer-b", now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong peer err = %v, want ErrUnauthorized", err)
	}

	// Evict generation 1 -> rejects gen 1 immediately AND persists watermark across restart.
	if err := reloaded.EvictGeneration("swm-test-1", "build_artifact", 1); err != nil {
		t.Fatalf("EvictGeneration: %v", err)
	}
	if _, err := reloaded.AuthorizeTrusted(sg1, "peer-a", now); !errors.Is(err, ErrLeaseEvicted) {
		t.Fatalf("evicted gen1 AuthorizeTrusted = %v, want ErrLeaseEvicted", err)
	}
	if err := reloaded.Put(sg1); !errors.Is(err, ErrLeaseEvicted) {
		t.Fatalf("re-inserting evicted gen1 Put = %v, want ErrLeaseEvicted", err)
	}

	// Reload again after eviction -> gen 1 stays evicted, gen 2 succeeds.
	reloaded2, err := OpenStore(storePath, StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenStore(reload2): %v", err)
	}
	if got := reloaded2.MinLeaseGeneration("swm-test-1", "build_artifact"); got != 2 {
		t.Fatalf("MinLeaseGeneration = %d, want 2", got)
	}
	if _, err := reloaded2.AuthorizeTrusted(sg1, "peer-a", now); !errors.Is(err, ErrLeaseEvicted) {
		t.Fatalf("post-restart evicted gen1 = %v, want ErrLeaseEvicted", err)
	}
	sg2, err := Sign(issuerID, sampleGrant("peer-a", 2, "fence-2", []byte("gen2-artifact"), now.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded2.Put(sg2); err != nil {
		t.Fatalf("Put(sg2): %v", err)
	}
	if _, err := reloaded2.AuthorizeTrusted(sg2, "peer-a", now); err != nil {
		t.Fatalf("AuthorizeTrusted(sg2): %v", err)
	}

	// Fence revocation persists across restart.
	if err := reloaded2.RevokeFence("fence-2"); err != nil {
		t.Fatalf("RevokeFence: %v", err)
	}
	reloaded3, err := OpenStore(storePath, StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenStore(reload3): %v", err)
	}
	if _, err := reloaded3.AuthorizeTrusted(sg2, "peer-a", now); !errors.Is(err, ErrLeaseEvicted) {
		t.Fatalf("revoked fence after reload = %v, want ErrLeaseEvicted", err)
	}

	// Wider permissions on store file fail closed on reload.
	if err := os.Chmod(store.Path(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(storePath, StoreOptions{TrustedIssuers: []nex.Public{issuerPub}}); err == nil {
		t.Fatal("OpenStore accepted world/group-readable 0644 store file")
	}
}

func TestGrantStorePutRollbackOnSaveFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions")
	}
	issuerID, issuerPub := mustIdentity(t)
	now := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	storeDir := filepath.Join(t.TempDir(), "state")
	storePath := filepath.Join(storeDir, "grants.json")
	store, err := OpenStore(storePath, StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
		MaxGrants:      1,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := Sign(issuerID, sampleGrant("peer-a", 1, "fence-a", []byte("active"), now.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(active); err != nil {
		t.Fatalf("Put(active): %v", err)
	}
	before, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}

	// Make the next atomic save fail (temp-file create in a read-only dir).
	if err := os.Chmod(storeDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(storeDir, 0o700) })

	// At MaxGrants=1 this Put must evict `active` to make room; the save fails.
	incoming, err := Sign(issuerID, sampleGrant("peer-b", 1, "fence-b", []byte("incoming"), now.Add(2*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(incoming); err == nil {
		t.Fatal("Put succeeded despite read-only store directory")
	}

	// Memory must equal pre-Put state: evicted grant restored, new grant absent.
	if store.Count() != 1 {
		t.Fatalf("Count after failed Put = %d, want 1", store.Count())
	}
	if _, err := store.AuthorizeTrusted(active, "peer-a", now); err != nil {
		t.Fatalf("evicted active grant not restored after failed Put: %v", err)
	}
	if _, err := store.Lookup(incoming.Key(), now); !errors.Is(err, ErrGrantNotFound) {
		t.Fatalf("failed Put left incoming grant in memory: %v", err)
	}
	// Disk is untouched and no temp files leaked.
	after, err := os.ReadFile(storePath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("store file changed after failed Put: err=%v", err)
	}
	entries, err := os.ReadDir(storeDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("store dir entries after failed Put = %v, err=%v", entries, err)
	}

	// Once writable again, the same Put succeeds and evicts as designed.
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(incoming); err != nil {
		t.Fatalf("Put after recovery: %v", err)
	}
	if _, err := store.Lookup(active.Key(), now); !errors.Is(err, ErrGrantNotFound) {
		t.Fatalf("capacity eviction did not occur after successful Put: %v", err)
	}
	reloaded, err := OpenStore(storePath, StoreOptions{TrustedIssuers: []nex.Public{issuerPub}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.AuthorizeTrusted(incoming, "peer-b", now); err != nil {
		t.Fatalf("incoming grant not durable: %v", err)
	}
}

func TestGrantStoreConcurrentRace(t *testing.T) {
	issuerID, issuerPub := mustIdentity(t)
	now := time.Now().UTC()
	store, err := OpenStore(filepath.Join(t.TempDir(), "grants.json"), StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sg, err := Sign(issuerID, sampleGrant(
				fmt.Sprintf("peer-%d", idx),
				uint64(idx+1),
				fmt.Sprintf("fence-%d", idx),
				[]byte(fmt.Sprintf("payload-%d", idx)),
				now.Add(time.Hour),
			))
			if err != nil {
				t.Errorf("Sign: %v", err)
				return
			}
			if err := store.Put(sg); err != nil {
				t.Errorf("Put(%d): %v", idx, err)
				return
			}
			if _, err := store.AuthorizeTrusted(sg, sg.Peer, now); err != nil {
				t.Errorf("AuthorizeTrusted(%d): %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	if store.Count() != 12 {
		t.Fatalf("Count = %d, want 12", store.Count())
	}
}
