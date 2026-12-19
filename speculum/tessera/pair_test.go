package tessera_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/catena-kit/speculum/tessera"
	"github.com/WillBeebe/nexum/v3/nex"
)

func public(t *testing.T) nex.Public {
	t.Helper()
	_, pub, err := speculum.GenerateKeyPair("operator", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return pub.Public
}

func fingerprint(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func TestPinBothRoles(t *testing.T) {
	a, b := public(t), public(t)
	pair, err := tessera.NewPair(a, a.ID(), b, b.ID())
	if err != nil {
		t.Fatal(err)
	}
	aID, bID := a.ID(), b.ID()
	a.Signing[0] ^= 1
	b.Encryption[0] ^= 1
	if pair.Owner.ID() != aID || pair.Witness.ID() != bID {
		t.Fatal("input mutation changed pinned keys")
	}
	a, b = pair.Owner, pair.Witness
	for _, tc := range []struct {
		name               string
		ownerID, witnessID string
	}{
		{"wrong owner", bID, bID}, {"wrong witness", aID, aID}, {"swapped", bID, aID}, {"missing owner", "", bID}, {"missing witness", aID, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tessera.NewPair(a, tc.ownerID, b, tc.witnessID); err == nil {
				t.Fatal("accepted mismatched pins")
			}
		})
	}
	for name, c := range map[string]nex.Public{
		"same identity":          a,
		"shared signer":          {Signing: a.Signing, Encryption: b.Encryption},
		"shared encryption":      {Signing: b.Signing, Encryption: a.Encryption},
		"zero signing key":       {Signing: make([]byte, 32), Encryption: b.Encryption},
		"invalid encryption key": {Signing: b.Signing, Encryption: make([]byte, 32)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := tessera.NewPair(a, aID, c, c.ID()); err == nil {
				t.Fatal("accepted invalid key pair")
			}
		})
	}
}

func TestCanonicalWire(t *testing.T) {
	a, b := public(t), public(t)
	pair, err := tessera.NewPair(a, a.ID(), b, b.ID())
	if err != nil {
		t.Fatal(err)
	}
	wire, pin, err := pair.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := json.Marshal(a)
	witness, _ := json.Marshal(b)
	want := "{\"schema\":\"tessera/pair/v1\",\"owner\":" + string(owner) + ",\"witness\":" + string(witness) + "}\n"
	if string(wire) != want || pin != fingerprint(wire) {
		t.Fatal("wire format or digest changed")
	}
	got, err := tessera.Verify(wire, pin)
	if err != nil || got.Owner.ID() != a.ID() || got.Witness.ID() != b.ID() {
		t.Fatalf("round trip failed, %v", err)
	}
	for name, bad := range map[string][]byte{
		"duplicate":   bytes.Replace(wire, []byte("{"), []byte("{\"schema\":\"other\","), 1),
		"unknown":     bytes.Replace(wire, []byte("{"), []byte("{\"allow\":true,"), 1),
		"wrong case":  bytes.Replace(wire, []byte("owner"), []byte("OWNER"), 1),
		"schema":      bytes.Replace(wire, []byte("/v1"), []byte("/v2"), 1),
		"no LF":       bytes.TrimSpace(wire),
		"extra value": slices.Concat(wire, wire),
		"oversized":   make([]byte, tessera.MaxPairBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := tessera.Verify(bad, fingerprint(bad)); err == nil {
				t.Fatal("accepted noncanonical wire")
			}
		})
	}
	pair.Owner, pair.Witness = pair.Witness, pair.Owner
	swapped, _, err := pair.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tessera.Verify(swapped, pin); err == nil {
		t.Fatal("accepted swapped roles")
	}
}

func TestRotateOnlyOneRole(t *testing.T) {
	a, b, c := public(t), public(t), public(t)
	initial, err := tessera.NewPair(a, a.ID(), b, b.ID())
	if err != nil {
		t.Fatal(err)
	}
	wire, pin, err := initial.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"owner", "witness"} {
		next, err := tessera.Rotate(wire, pin, role, c, c.ID())
		if err != nil {
			t.Fatal(err)
		}
		ownerID, witnessID := a.ID(), b.ID()
		if role == "owner" {
			ownerID = c.ID()
		} else {
			witnessID = c.ID()
		}
		if next.Owner.ID() != ownerID || next.Witness.ID() != witnessID {
			t.Fatal("wrong identity rotated")
		}
		newWire, newPin, err := next.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tessera.Verify(newWire, pin); err == nil {
			t.Fatal("replacement trusted before explicit repin")
		}
		if _, err := tessera.Verify(wire, newPin); err == nil {
			t.Fatal("retired pair still valid under new pin")
		}
		if _, err := tessera.Verify(newWire, newPin); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, pin, role string
		key             nex.Public
		id              string
	}{
		{"stale", c.ID(), "owner", c, c.ID()},
		{"bad role", pin, "admin", c, c.ID()},
		{"new ID mismatch", pin, "owner", c, b.ID()},
		{"unchanged", pin, "owner", a, a.ID()},
		{"reuse other role", pin, "owner", b, b.ID()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tessera.Rotate(wire, tc.pin, tc.role, tc.key, tc.id); err == nil {
				t.Fatal("accepted bad rotation")
			}
		})
	}
}
