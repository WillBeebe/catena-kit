// Package testis coordinates an offline reproduction challenge. The verifier
// supplies trusted keys and inputs separately from the two signed replies.
package testis

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/catena-kit/speculum/tessera"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	streamPrefix = "testis/request/v1/"
	Lifetime     = 24 * time.Hour
	Owner        = "owner"
	Witness      = "witness"
)

// Pair is the tessera/pair/v1 record. It is a local trust input, never a
// credential supplied by the person asking for a build.
type Pair tessera.Pair

func (p Pair) Validate() error {
	if err := tessera.Pair(p).Validate(); err != nil {
		return errors.New("expected two independently pinned, distinct Tessera identities")
	}
	return nil
}

type Inputs struct {
	Source string `json:"source_sha256"`
	Recipe string `json:"recipe_sha256"`
}

func (i Inputs) validate() error {
	if speculum.ValidateSHA256(i.Source) != nil || speculum.ValidateSHA256(i.Recipe) != nil {
		return errors.New("source and recipe require lowercase SHA-256 digests")
	}
	return nil
}

type challenge struct {
	WitnessID string `json:"witness_id"`
	Inputs    Inputs `json:"inputs"`
}

// Issue creates one signed invitation. No build runs as a consequence.
func Issue(p Pair, inputs Inputs, key nex.Identity, now time.Time) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	if err := p.Validate(); err != nil {
		return zero, err
	}
	if err := inputs.validate(); err != nil {
		return zero, err
	}
	pub, err := speculum.ValidatePrivateKey(key)
	if err != nil || pub.ID() != p.Owner.ID() {
		return zero, errors.New("request must be signed by the pinned owner")
	}
	if now.IsZero() {
		return zero, errors.New("missing clock")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return zero, err
	}
	payload, err := json.Marshal(challenge{p.Witness.ID(), inputs})
	if err != nil {
		return zero, err
	}
	stream := streamPrefix + hex.EncodeToString(nonce)
	genesis, err := nex.PacketGenesisHash(stream, nex.PacketKindWork, p.Owner.ID())
	if err != nil {
		return zero, err
	}
	return nex.SignPacket(key, nex.SignedPacket{
		StreamID: stream, Kind: nex.PacketKindWork, TotalPackets: 1,
		PrevPacketHash: genesis, PayloadBytes: payload, CreatedAtUTC: now.UTC().Format(time.RFC3339Nano),
	})
}

// Job can only be opened after checking the locally selected inputs.
type Job struct {
	pair   Pair
	inputs Inputs
	id     string
	issued time.Time
}

func Open(p Pair, inputs Inputs, packet nex.SignedPacket, now time.Time) (*Job, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := inputs.validate(); err != nil {
		return nil, err
	}
	if err := nex.VerifyPacket(p.Owner, packet); err != nil {
		return nil, err
	}
	if packet.Kind != nex.PacketKindWork || packet.Seq != 0 || packet.TotalPackets != 1 ||
		len(packet.StreamID) != len(streamPrefix)+32 || packet.StreamID[:len(streamPrefix)] != streamPrefix {
		return nil, errors.New("wrong request stream")
	}
	if _, err := hex.DecodeString(packet.StreamID[len(streamPrefix):]); err != nil {
		return nil, err
	}
	genesis, err := nex.PacketGenesisHash(packet.StreamID, nex.PacketKindWork, p.Owner.ID())
	if err != nil || packet.PrevPacketHash != genesis {
		return nil, errors.New("wrong request genesis")
	}
	expected, err := json.Marshal(challenge{p.Witness.ID(), inputs})
	if err != nil || !bytes.Equal(packet.PayloadBytes, expected) {
		return nil, errors.New("signed witness, source or recipe does not match local selection")
	}
	issued, err := time.Parse(time.RFC3339Nano, packet.CreatedAtUTC)
	if err != nil || now.Before(issued) || !now.Before(issued.Add(Lifetime)) {
		return nil, errors.New("request outside its time window")
	}
	id, err := packet.TryPacketHash()
	if err != nil {
		return nil, err
	}
	// Detach pins from caller-owned slices before retaining them.
	clone := func(k nex.Public) nex.Public {
		return nex.Public{Signing: bytes.Clone(k.Signing), Encryption: bytes.Clone(k.Encryption)}
	}
	return &Job{Pair{p.Schema, clone(p.Owner), clone(p.Witness)}, inputs, id, issued}, nil
}

func (j *Job) ID() string { return j.id }

func (j *Job) key(role string) (nex.Public, error) {
	switch role {
	case Owner:
		return j.pair.Owner, nil
	case Witness:
		return j.pair.Witness, nil
	default:
		return nex.Public{}, fmt.Errorf("unknown role %q", role)
	}
}

// Respond attests a local artifact. Neither keys nor private paths travel
// with the challenge. RecipeNote binds the signed result to this exact run.
func (j *Job) Respond(role string, key nex.Identity, artifact string, now time.Time) (speculum.AttestationEnvelope, error) {
	var zero speculum.AttestationEnvelope
	pin, err := j.key(role)
	if err != nil {
		return zero, err
	}
	pub, err := speculum.ValidatePrivateKey(key)
	if err != nil || pub.ID() != pin.ID() {
		return zero, errors.New("key does not match pinned role")
	}
	if now.Before(j.issued) || !now.Before(j.issued.Add(Lifetime)) {
		return zero, errors.New("request outside its time window")
	}
	return speculum.AttestFile(speculum.AttestOptions{Identity: key, ArtifactPath: artifact, ArtifactName: "output",
		SourceRevision: j.inputs.Source, RecipeDigest: j.inputs.Recipe, RecipeNote: "testis/v1/" + j.id, BuilderLabel: role, Now: now})
}

func (j *Job) Verify(role string, reply *speculum.AttestationEnvelope, now time.Time) (speculum.FileDigest, error) {
	var zero speculum.FileDigest
	pin, err := j.key(role)
	if err != nil {
		return zero, err
	}
	if reply == nil {
		return zero, errors.New("missing reply")
	}
	a, _, err := speculum.VerifyAttestation(reply, pin)
	if err != nil {
		return zero, err
	}
	when, err := time.Parse(time.RFC3339Nano, a.CreatedAtUTC)
	if err != nil || when.Before(j.issued) || when.After(now) || !now.Before(j.issued.Add(Lifetime)) ||
		a.RecipeNote != "testis/v1/"+j.id || a.BuilderLabel != role || a.SourceRevision != j.inputs.Source ||
		a.RecipeDigest != j.inputs.Recipe || a.ArtifactName != "output" {
		return zero, errors.New("reply does not belong to this request, time window or role")
	}
	return speculum.FileDigest{SHA256: a.ArtifactSHA256, Size: a.ArtifactSize}, nil
}

type Result struct {
	RequestID       string `json:"request_id"`
	Verdict         string `json:"verdict"`
	OwnerSHA256     string `json:"owner_sha256,omitempty"`
	WitnessSHA256   string `json:"witness_sha256,omitempty"`
	Size            int64  `json:"owner_size"`
	FirstDifference *int64 `json:"first_difference,omitempty"`
}

// Compare requires real files. Only the absence of a witness reply is
// classified as unavailable. A corrupt reply or missing artifact is an error.
func (j *Job) Compare(a, b *speculum.AttestationEnvelope, fileA, fileB string, now time.Time) (Result, error) {
	r := Result{RequestID: j.id, Verdict: "unverifiable"}
	da, err := j.Verify(Owner, a, now)
	if err != nil {
		return r, err
	}
	r.OwnerSHA256, r.Size = da.SHA256, da.Size
	if b == nil {
		f, err := speculum.HashFile(fileA)
		if err != nil || f != da {
			return r, errors.New("unverifiable owner artifact")
		}
		r.Verdict = "unavailable"
		return r, nil
	}
	db, err := j.Verify(Witness, b, now)
	if err != nil {
		return r, err
	}
	r.WitnessSHA256 = db.SHA256
	left, err := os.Lstat(fileA)
	if err != nil {
		return r, err
	}
	right, err := os.Lstat(fileB)
	if err != nil {
		return r, err
	}
	if os.SameFile(left, right) {
		return r, errors.New("owner and witness outputs must be separate files")
	}
	c := speculum.Compare(speculum.CompareOptions{AttestationA: a, KeyA: j.pair.Owner, AttestationB: b, KeyB: j.pair.Witness,
		ArtifactPathA: fileA, ArtifactPathB: fileB, RequireFiles: true, ExpectedSourceRevision: j.inputs.Source, ExpectedRecipeDigest: j.inputs.Recipe})
	if !c.FilesCompared || (c.Verdict != speculum.VerdictReproduced && c.Verdict != speculum.VerdictSignedMismatch) {
		return r, errors.New("Speculum could not verify both files against the signed replies")
	}
	r.Verdict = string(c.Verdict)
	if c.SignedMismatch != nil {
		r.FirstDifference = c.SignedMismatch.FirstDiffOffset
	}
	return r, nil
}
