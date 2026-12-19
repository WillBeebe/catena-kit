package testis

import (
	"bytes"
	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/nexum/v3/nex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestExchange(t *testing.T) {
	a, b := must(nex.NewIdentity()), must(nex.NewIdentity())
	p := Pair{"tessera/pair/v1", must(a.Public()), must(b.Public())}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	in := Inputs{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	packet := must(Issue(p, in, a, now))
	job := must(Open(p, in, packet, now))
	d := t.TempDir()
	fileA, fileB := filepath.Join(d, "a"), filepath.Join(d, "b")
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(fileA, "one")
	write(fileB, "one")
	ra := must(job.Respond(Owner, a, fileA, now))
	rb := must(job.Respond(Witness, b, fileB, now))
	if _, err := job.Compare(&ra, &rb, fileA, fileA, now); err == nil {
		t.Fatal("same artifact supplied twice")
	}
	if r := must(job.Compare(&ra, &rb, fileA, fileB, now)); r.Verdict != "reproduced" {
		t.Fatal(r)
	}
	if r := must(job.Compare(&ra, nil, fileA, "", now)); r.Verdict != "unavailable" {
		t.Fatal(r)
	}
	if _, err := job.Compare(&ra, &rb, fileA, "", now); err == nil {
		t.Fatal("missing file")
	}
	write(fileB, "two")
	if r, err := job.Compare(&ra, &rb, fileA, fileB, now); err == nil || r.Verdict != "unverifiable" {
		t.Fatal("modified file", r)
	}
	rb = must(job.Respond(Witness, b, fileB, now))
	if r := must(job.Compare(&ra, &rb, fileA, fileB, now)); r.Verdict != "signed_mismatch" || r.FirstDifference == nil || *r.FirstDifference != 0 {
		t.Fatal(r)
	}
	if _, err := job.Respond(Witness, a, fileB, now); err == nil {
		t.Fatal("owner signed as witness")
	}
	if _, err := job.Verify(Witness, &ra, now); err == nil {
		t.Fatal("wrong signer")
	}
	if _, err := job.Verify(Witness, &rb, now.Add(Lifetime)); err == nil {
		t.Fatal("late verification")
	}
	if _, err := job.Respond(Owner, a, fileA, now.Add(Lifetime)); err == nil {
		t.Fatal("late response")
	}
	if _, err := job.Verify(Owner, nil, now); err == nil {
		t.Fatal("empty response")
	}
	replay := must(Open(p, in, must(Issue(p, in, a, now)), now))
	if _, err := replay.Verify(Witness, &rb, now); err == nil {
		t.Fatal("reply reused against another request")
	}
	rb.Payload.ArtifactSHA256 = ra.Payload.ArtifactSHA256
	if _, err := job.Verify(Witness, &rb, now); err == nil {
		t.Fatal("changed attestation")
	}
	write(fileA, "two")
	if _, err := job.Compare(&ra, nil, fileA, "", now); err == nil {
		t.Fatal("invalid owner classified as missing witness")
	}
}

func TestPinsAndPacket(t *testing.T) {
	a, b, c := must(nex.NewIdentity()), must(nex.NewIdentity()), must(nex.NewIdentity())
	p := Pair{"tessera/pair/v1", must(a.Public()), must(b.Public())}
	in := Inputs{strings.Repeat("d", 64), strings.Repeat("e", 64)}
	now := time.Now().UTC()
	good := must(Issue(p, in, a, now))
	if _, err := Issue(p, in, b, now); err == nil {
		t.Fatal("request from witness")
	}
	if _, err := Issue(p, Inputs{}, a, now); err == nil {
		t.Fatal("empty inputs")
	}
	for _, when := range []time.Time{now.Add(-time.Nanosecond), now.Add(Lifetime)} {
		if _, err := Open(p, in, good, when); err == nil {
			t.Fatal("stale or future request")
		}
	}
	for _, wrong := range []Inputs{{in.Source, in.Source}, {in.Recipe, in.Recipe}} {
		if _, err := Open(p, wrong, good, now); err == nil {
			t.Fatal("wrong local inputs")
		}
	}
	q := p
	q.Witness = must(c.Public())
	if _, err := Open(q, in, good, now); err == nil {
		t.Fatal("wrong recipient")
	}
	q.Witness.Signing = p.Owner.Signing
	if q.Validate() == nil {
		t.Fatal("shared signing key")
	}
	q.Witness = must(c.Public())
	q.Witness.Encryption = p.Owner.Encryption
	if q.Validate() == nil {
		t.Fatal("shared encryption key")
	}
	bad := good
	bad.PayloadBytes = bytes.Clone(good.PayloadBytes)
	bad.PayloadBytes[0] ^= 1
	if _, err := Open(p, in, bad, now); err == nil {
		t.Fatal("tampered packet")
	}
	key := must(a.Public())
	genesis := must(nex.PacketGenesisHash("other", nex.PacketKindWork, key.ID()))
	other := must(nex.SignPacket(a, nex.SignedPacket{Kind: nex.PacketKindWork, StreamID: "other", TotalPackets: 1, PrevPacketHash: genesis, PayloadBytes: good.PayloadBytes, CreatedAtUTC: good.CreatedAtUTC}))
	if _, err := Open(p, in, other, now); err == nil {
		t.Fatal("foreign signed stream")
	}
	var envelope speculum.AttestationEnvelope
	job := must(Open(p, in, good, now))
	if _, err := job.Verify(Owner, &envelope, now); err == nil {
		t.Fatal("invalid envelope")
	}
}
