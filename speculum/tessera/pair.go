// Package tessera creates and checks role-bound pairs of independently pinned
// Nexum public identities. Pairing does not grant permission to run work.
package tessera

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	Schema       = "tessera/pair/v1"
	MaxPairBytes = 1024
)

// Pair is serialized as compact JSON in this exact order, with one trailing LF.
// Always retain its fingerprint separately from the record.
type Pair struct {
	Schema  string     `json:"schema"`
	Owner   nex.Public `json:"owner"`
	Witness nex.Public `json:"witness"`
}

// NewPair compares both full public identities with the operator's trusted
// pins. The labels and IDs printed inside the supplied files are not pins.
func NewPair(owner nex.Public, ownerID string, witness nex.Public, witnessID string) (Pair, error) {
	pair := Pair{Schema, clone(owner), clone(witness)}
	if err := pair.Validate(); err != nil {
		return Pair{}, err
	}
	if pair.Owner.ID() != ownerID {
		return Pair{}, errors.New("owner public ID does not match pin")
	}
	if pair.Witness.ID() != witnessID {
		return Pair{}, errors.New("witness public ID does not match pin")
	}
	return pair, nil
}

func clone(p nex.Public) nex.Public {
	return nex.Public{Signing: slices.Clone(p.Signing), Encryption: slices.Clone(p.Encryption)}
}

// Validate checks the schema and requires distinct signing and encryption keys.
func (p Pair) Validate() error {
	if p.Schema != Schema {
		return errors.New("unexpected pairing schema")
	}
	if err := speculum.ValidatePublicKey(p.Owner); err != nil {
		return fmt.Errorf("owner: %w", err)
	}
	if err := speculum.ValidatePublicKey(p.Witness); err != nil {
		return fmt.Errorf("witness: %w", err)
	}
	if speculum.SameSigner(p.Owner, p.Witness) {
		return errors.New("owner and witness share a signing key")
	}
	if bytes.Equal(p.Owner.Encryption, p.Witness.Encryption) {
		return errors.New("owner and witness share an encryption key")
	}
	return nil
}

// Marshal returns the canonical record and the lowercase SHA-256 digest of
// those exact bytes, including the newline.
func (p Pair) Marshal() ([]byte, string, error) {
	if err := p.Validate(); err != nil {
		return nil, "", err
	}
	wire, err := json.Marshal(p)
	if err != nil {
		return nil, "", err
	}
	wire = append(wire, '\n')
	sum := sha256.Sum256(wire)
	return wire, hex.EncodeToString(sum[:]), nil
}

// Verify rejects missing or stale fingerprints, changed roles, ambiguous JSON
// and noncanonical encodings. expected must come from a trusted source.
func Verify(wire []byte, expected string) (Pair, error) {
	if len(wire) > MaxPairBytes {
		return Pair{}, errors.New("oversized pairing record")
	}
	var p Pair
	if err := json.Unmarshal(wire, &p); err != nil {
		return Pair{}, fmt.Errorf("pair: %w", err)
	}
	canonical, pin, err := p.Marshal()
	if err != nil {
		return Pair{}, err
	}
	if !bytes.Equal(wire, canonical) {
		return Pair{}, errors.New("noncanonical pairing record")
	}
	if pin != expected {
		return Pair{}, errors.New("pair fingerprint does not match pin")
	}
	return p, nil
}

// Rotate replaces just one role with a separately authenticated new identity.
// The caller must adopt the new fingerprint explicitly to retire the old pair.
func Rotate(wire []byte, currentPin, role string, replacement nex.Public, replacementID string) (Pair, error) {
	pair, err := Verify(wire, currentPin)
	if err != nil {
		return Pair{}, err
	}
	var target *nex.Public
	switch role {
	case "owner":
		target = &pair.Owner
	case "witness":
		target = &pair.Witness
	default:
		return Pair{}, errors.New("role must be owner or witness")
	}
	if err := speculum.ValidatePublicKey(replacement); err != nil {
		return Pair{}, err
	}
	if replacement.ID() != replacementID {
		return Pair{}, errors.New("replacement public ID does not match pin")
	}
	if speculum.SameSigner(*target, replacement) || bytes.Equal(target.Encryption, replacement.Encryption) {
		return Pair{}, errors.New("rotation requires new signing and encryption keys")
	}
	*target = clone(replacement)
	if err := pair.Validate(); err != nil {
		return Pair{}, err
	}
	return pair, nil
}
