package speculum_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestKeyPairRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "keys", "builder-a.private.json")
	pubPath := filepath.Join(dir, "keys", "builder-a.public.json")

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	priv, pub, err := speculum.GenerateKeyPair("builder-a", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	if err := speculum.WriteKeyPair(privPath, pubPath, priv, pub, false); err != nil {
		t.Fatalf("WriteKeyPair: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(privPath)
		if err != nil {
			t.Fatalf("stat private key: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("private key mode = %o, want 0600", got)
		}
	}

	// Refuse overwrite without force.
	if err := speculum.WriteKeyPair(privPath, pubPath, priv, pub, false); !errors.Is(err, speculum.ErrFileExists) {
		t.Fatalf("WriteKeyPair without force err = %v, want ErrFileExists", err)
	}
	// Allow overwrite with force.
	if err := speculum.WriteKeyPair(privPath, pubPath, priv, pub, true); err != nil {
		t.Fatalf("WriteKeyPair with force: %v", err)
	}

	loadedPriv, err := speculum.LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	loadedPub, err := speculum.LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	if loadedPriv.PublicID != pub.PublicID || loadedPub.PublicID != pub.PublicID {
		t.Fatalf("public IDs mismatch after round trip")
	}
	if !bytes.Equal(loadedPriv.Public.Signing, loadedPub.Public.Signing) {
		t.Fatalf("Ed25519 signing keys mismatch after round trip")
	}

	// Same path for private and public key must be rejected.
	if err := speculum.WriteKeyPair(privPath, privPath, priv, pub, true); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("WriteKeyPair identical paths err = %v, want ErrInvalidInput", err)
	}
}

func TestInvalidKeysRejected(t *testing.T) {
	dir := t.TempDir()

	if err := speculum.ValidatePublicKey(nex.Public{}); !errors.Is(err, speculum.ErrInvalidKey) {
		t.Fatalf("empty public key err = %v, want ErrInvalidKey", err)
	}
	zeroPub := nex.Public{Signing: make([]byte, 32), Encryption: make([]byte, 32)}
	if err := speculum.ValidatePublicKey(zeroPub); !errors.Is(err, speculum.ErrInvalidKey) {
		t.Fatalf("all-zero public key err = %v, want ErrInvalidKey", err)
	}

	// Unknown JSON field in key file must fail strict decode.
	badJSON := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(badJSON, []byte(`{"schema":"speculum/public-key/v1","unexpected":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := speculum.LoadPublicKey(badJSON); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("unknown field key err = %v, want ErrInvalidInput", err)
	}

	// Missing file returns ErrMissingData.
	if _, err := speculum.LoadPublicKey(filepath.Join(dir, "missing.json")); !errors.Is(err, speculum.ErrMissingData) {
		t.Fatalf("missing key err = %v, want ErrMissingData", err)
	}

	// Corrupted public_id in valid JSON fails validation.
	_, pub, err := speculum.GenerateKeyPair("ok", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "corrupt-id.json")
	raw := []byte(`{"schema":"speculum/public-key/v1","public_id":"0000000000000000000000000000000000000000000000000000000000000000","ed25519_sha256":"` + pub.Ed25519SHA256 + `","created_at_utc":"2026-12-13T00:00:00Z","public":{"signing_key":"","encryption_key":""}}`)
	if err := os.WriteFile(pubPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := speculum.LoadPublicKey(pubPath); !errors.Is(err, speculum.ErrInvalidKey) {
		t.Fatalf("corrupted key err = %v, want ErrInvalidKey", err)
	}
}

func TestSameSignerRejectsSharedEd25519WithDifferentX25519(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	privA, pubA, err := speculum.GenerateKeyPair("builder-a", now)
	if err != nil {
		t.Fatal(err)
	}
	// Construct a second Nexum identity sharing the EXACT same Ed25519 signing
	// key but a different X25519 encryption key so Public.ID() differs.
	altEnc, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idSpoof := nex.Identity{
		Signing:    append([]byte(nil), privA.Identity.Signing...),
		Encryption: altEnc.Bytes(),
	}
	pubSpoof, err := idSpoof.Public()
	if err != nil {
		t.Fatal(err)
	}
	if pubA.Public.ID() == pubSpoof.ID() {
		t.Fatalf("expected different Nexum Public.ID() for distinct X25519 keys")
	}
	if !speculum.SameSigner(pubA.Public, pubSpoof) {
		t.Fatalf("SameSigner must detect shared Ed25519 signing key even when X25519 differs")
	}

	artPath := filepath.Join(dir, "app.bin")
	if err := os.WriteFile(artPath, []byte("binary-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipePath := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(recipePath, []byte("go build -trimpath\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	attA, err := speculum.AttestFile(speculum.AttestOptions{
		Identity:       privA.Identity,
		ArtifactPath:   artPath,
		SourceRevision: "git:abc123",
		RecipeFile:     recipePath,
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attSpoof, err := speculum.AttestFile(speculum.AttestOptions{
		Identity:       idSpoof,
		ArtifactPath:   artPath,
		SourceRevision: "git:abc123",
		RecipeFile:     recipePath,
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}

	rep := speculum.Compare(speculum.CompareOptions{
		AttestationA: &attA,
		KeyA:         pubA.Public,
		AttestationB: &attSpoof,
		KeyB:         pubSpoof,
	})
	if rep.Verdict != speculum.VerdictUnverifiable || rep.Status != speculum.StatusError {
		t.Fatalf("got verdict=%s status=%s, want unverifiable/error", rep.Verdict, rep.Status)
	}
	if !containsReason(rep.Issues, speculum.ReasonSameSigner) {
		t.Fatalf("expected ReasonSameSigner in %+v", rep.Issues)
	}
}

func TestHashAndCompareFilesStreamingMultiChunk(t *testing.T) {
	dir := t.TempDir()

	// >128 KiB to span multiple 64 KiB streaming chunks.
	base := bytes.Repeat([]byte("speculum-chunk-data-"), 8000) // 160,000 bytes
	diffMid := append([]byte(nil), base...)
	diffMid[70123] ^= 0xff
	longer := append(append([]byte(nil), base...), 'X')

	pathA := filepath.Join(dir, "a.bin")
	pathSame := filepath.Join(dir, "same.bin")
	pathDiff := filepath.Join(dir, "diff.bin")
	pathLonger := filepath.Join(dir, "longer.bin")

	for p, data := range map[string][]byte{
		pathA:      base,
		pathSame:   base,
		pathDiff:   diffMid,
		pathLonger: longer,
	} {
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	eq, err := speculum.CompareFilesStreaming(pathA, pathSame)
	if err != nil {
		t.Fatalf("CompareFilesStreaming equal: %v", err)
	}
	if !eq.ByteEqual || eq.FirstDiffOffset != nil || eq.SHA256A != eq.SHA256B || eq.SizeA != int64(len(base)) {
		t.Fatalf("unexpected equal result: %+v", eq)
	}

	ne, err := speculum.CompareFilesStreaming(pathA, pathDiff)
	if err != nil {
		t.Fatalf("CompareFilesStreaming diff: %v", err)
	}
	if ne.ByteEqual || ne.FirstDiffOffset == nil || *ne.FirstDiffOffset != 70123 {
		t.Fatalf("expected FirstDiffOffset=70123, got %+v", ne)
	}

	lenDiff, err := speculum.CompareFilesStreaming(pathA, pathLonger)
	if err != nil {
		t.Fatalf("CompareFilesStreaming lenDiff: %v", err)
	}
	if lenDiff.ByteEqual || lenDiff.FirstDiffOffset == nil || *lenDiff.FirstDiffOffset != int64(len(base)) {
		t.Fatalf("expected FirstDiffOffset=%d, got %+v", len(base), lenDiff)
	}

	// Directory must be rejected.
	if _, err := speculum.HashFile(dir); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("HashFile(dir) err = %v, want ErrInvalidInput", err)
	}
}

func TestValidateSHA256(t *testing.T) {
	valid := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if err := speculum.ValidateSHA256(valid); err != nil {
		t.Fatalf("valid sha256 rejected: %v", err)
	}
	cases := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", speculum.ErrMissingData},
		{"short", "abcd", speculum.ErrInvalidInput},
		{"uppercase", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", speculum.ErrInvalidInput},
		{"non-hex", "g3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", speculum.ErrInvalidInput},
	}
	for _, tc := range cases {
		if err := speculum.ValidateSHA256(tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestAttestAndVerifyTamperVectors(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)

	privA, pubA, err := speculum.GenerateKeyPair("alpha", now)
	if err != nil {
		t.Fatal(err)
	}
	_, pubB, err := speculum.GenerateKeyPair("beta", now)
	if err != nil {
		t.Fatal(err)
	}

	artPath := filepath.Join(dir, "tool.bin")
	if err := os.WriteFile(artPath, []byte("compiled-elf-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipePath := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(recipePath, []byte("CGO_ENABLED=0 go build -trimpath\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env, err := speculum.AttestFile(speculum.AttestOptions{
		Identity:       privA.Identity,
		ArtifactPath:   artPath,
		SourceRevision: "git:9f8e7d6c5b4a",
		RecipeFile:     recipePath,
		BuilderLabel:   "alpha",
		Now:            now,
	})
	if err != nil {
		t.Fatalf("AttestFile: %v", err)
	}

	// Positive verification.
	att, pktHash, err := speculum.VerifyAttestation(&env, pubA.Public)
	if err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}
	if att.ArtifactName != "tool.bin" || len(pktHash) != 64 {
		t.Fatalf("unexpected verified attestation: %+v hash=%q", att, pktHash)
	}

	// Wrong pinned public key must fail.
	if _, _, err := speculum.VerifyAttestation(&env, pubB.Public); !errors.Is(err, speculum.ErrSignatureInvalid) {
		t.Fatalf("wrong key err = %v, want ErrSignatureInvalid", err)
	}

	// Tamper vectors.
	tamperCases := []struct {
		name   string
		mutate func(*speculum.AttestationEnvelope)
		want   error
	}{
		{
			name: "payload artifact_sha256",
			mutate: func(e *speculum.AttestationEnvelope) {
				e.Payload.ArtifactSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
			},
			want: speculum.ErrTamperedAttestation,
		},
		{
			name:   "payload source_revision",
			mutate: func(e *speculum.AttestationEnvelope) { e.Payload.SourceRevision = "git:tampered" },
			want:   speculum.ErrTamperedAttestation,
		},
		{
			name: "proof signature bitflip",
			mutate: func(e *speculum.AttestationEnvelope) {
				e.Proof.Signature = append([]byte(nil), e.Proof.Signature...)
				e.Proof.Signature[0] ^= 0x01
			},
			want: speculum.ErrSignatureInvalid,
		},
		{
			name: "proof payload bytes",
			mutate: func(e *speculum.AttestationEnvelope) {
				e.Proof.PayloadBytes = append([]byte(nil), e.Proof.PayloadBytes...)
				e.Proof.PayloadBytes[len(e.Proof.PayloadBytes)-2] ^= 0x01
			},
			want: speculum.ErrTamperedAttestation,
		},
		{
			name: "proof prev_packet_hash",
			mutate: func(e *speculum.AttestationEnvelope) {
				e.Proof.PrevPacketHash = "1111111111111111111111111111111111111111111111111111111111111111"
			},
			want: speculum.ErrSignatureInvalid,
		},
		{
			name:   "proof kind",
			mutate: func(e *speculum.AttestationEnvelope) { e.Proof.Kind = nex.PacketKindWork },
			want:   speculum.ErrTamperedAttestation,
		},
		{
			name:   "proof total_packets",
			mutate: func(e *speculum.AttestationEnvelope) { e.Proof.TotalPackets = 2 },
			want:   speculum.ErrTamperedAttestation,
		},
		{
			name:   "envelope schema",
			mutate: func(e *speculum.AttestationEnvelope) { e.Schema = "speculum/other/v1" },
			want:   speculum.ErrTamperedAttestation,
		},
		{
			name:   "missing signature",
			mutate: func(e *speculum.AttestationEnvelope) { e.Proof.Signature = nil },
			want:   speculum.ErrMissingData,
		},
	}

	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := env
			tc.mutate(&cp)
			if _, _, err := speculum.VerifyAttestation(&cp, pubA.Public); !errors.Is(err, tc.want) {
				t.Fatalf("VerifyAttestation(%s) err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestCompareReproducedSignedMismatchAndUnverifiable(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	privA, pubA, err := speculum.GenerateKeyPair("builder-a", now)
	if err != nil {
		t.Fatal(err)
	}
	privB, pubB, err := speculum.GenerateKeyPair("builder-b", now)
	if err != nil {
		t.Fatal(err)
	}

	pubAPath := filepath.Join(dir, "a.pub.json")
	pubBPath := filepath.Join(dir, "b.pub.json")
	if err := speculum.WriteKeyPair(filepath.Join(dir, "a.priv.json"), pubAPath, privA, pubA, false); err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteKeyPair(filepath.Join(dir, "b.priv.json"), pubBPath, privB, pubB, false); err != nil {
		t.Fatal(err)
	}

	recipePath := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(recipePath, []byte("CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags=-buildid=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	otherRecipePath := filepath.Join(dir, "other-recipe.txt")
	if err := os.WriteFile(otherRecipePath, []byte("go build\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	const srcRev = "git:deadbeef1234567890"
	artAPath := filepath.Join(dir, "build-a.bin")
	artBPath := filepath.Join(dir, "build-b.bin")
	artDivPath := filepath.Join(dir, "build-b-divergent.bin")
	artPostTamperPath := filepath.Join(dir, "build-b-post-tamper.bin")

	payload := []byte("ELF-REPRODUCIBLE-ARTIFACT-0000")
	divergent := []byte("ELF-REPRODUCIBLE-ARTIFACT-0001")
	if err := os.WriteFile(artAPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artBPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artDivPath, divergent, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artPostTamperPath, []byte("MODIFIED-AFTER-SIGNING"), 0o644); err != nil {
		t.Fatal(err)
	}

	attA, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privA.Identity, ArtifactPath: artAPath, ArtifactName: "demo-app",
		SourceRevision: srcRev, RecipeFile: recipePath, BuilderLabel: "builder-a", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attB, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privB.Identity, ArtifactPath: artBPath, ArtifactName: "demo-app",
		SourceRevision: srcRev, RecipeFile: recipePath, BuilderLabel: "builder-b", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attBDiv, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privB.Identity, ArtifactPath: artDivPath, ArtifactName: "demo-app",
		SourceRevision: srcRev, RecipeFile: recipePath, BuilderLabel: "builder-b", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attBWrongSource, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privB.Identity, ArtifactPath: artBPath, ArtifactName: "demo-app",
		SourceRevision: "git:ffffffff", RecipeFile: recipePath, BuilderLabel: "builder-b", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attBWrongRecipe, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privB.Identity, ArtifactPath: artBPath, ArtifactName: "demo-app",
		SourceRevision: srcRev, RecipeFile: otherRecipePath, BuilderLabel: "builder-b", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	attAPath := filepath.Join(dir, "att-a.json")
	attBPath := filepath.Join(dir, "att-b.json")
	attBDivPath := filepath.Join(dir, "att-b-div.json")
	if err := speculum.WriteAttestation(attAPath, attA, false); err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteAttestation(attBPath, attB, false); err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteAttestation(attBDivPath, attBDiv, false); err != nil {
		t.Fatal(err)
	}

	t.Run("reproduced with actual files", func(t *testing.T) {
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA:       attAPath,
			KeyPathA:               pubAPath,
			AttestationPathB:       attBPath,
			KeyPathB:               pubBPath,
			ArtifactPathA:          artAPath,
			ArtifactPathB:          artBPath,
			RequireFiles:           true,
			ExpectedSourceRevision: srcRev,
			ExpectedRecipeFile:     recipePath,
		})
		if rep.Verdict != speculum.VerdictReproduced || rep.Status != speculum.StatusOK {
			t.Fatalf("got verdict=%s status=%s issues=%+v", rep.Verdict, rep.Status, rep.Issues)
		}
		if !rep.DistinctSigners || !rep.SourceRevisionMatch || !rep.RecipeDigestMatch || !rep.ArtifactDigestMatch || !rep.FilesCompared {
			t.Fatalf("expected all positive flags true: %+v", rep)
		}
		if rep.FileComparison == nil || !rep.FileComparison.ByteEqual {
			t.Fatalf("expected byte-equal FileComparison, got %+v", rep.FileComparison)
		}
		if rep.SignedMismatch != nil || len(rep.Issues) != 0 {
			t.Fatalf("unexpected mismatch/issues on reproduced verdict: %+v", rep)
		}
	})

	t.Run("reproduced with shared local artifact", func(t *testing.T) {
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA:   attAPath,
			KeyPathA:           pubAPath,
			AttestationPathB:   attBPath,
			KeyPathB:           pubBPath,
			SharedArtifactPath: artAPath,
			RequireFiles:       true,
		})
		if rep.Verdict != speculum.VerdictReproduced || rep.Status != speculum.StatusOK || !rep.FilesCompared {
			t.Fatalf("got verdict=%s status=%s issues=%+v", rep.Verdict, rep.Status, rep.Issues)
		}
	})

	t.Run("signed mismatch with actual files reported separately from unverifiable", func(t *testing.T) {
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA:       attAPath,
			KeyPathA:               pubAPath,
			AttestationPathB:       attBDivPath,
			KeyPathB:               pubBPath,
			ArtifactPathA:          artAPath,
			ArtifactPathB:          artDivPath,
			RequireFiles:           true,
			ExpectedSourceRevision: srcRev,
			ExpectedRecipeFile:     recipePath,
		})
		if rep.Verdict != speculum.VerdictSignedMismatch || rep.Status != speculum.StatusAttention {
			t.Fatalf("got verdict=%s status=%s, want signed_mismatch/attention", rep.Verdict, rep.Status)
		}
		if len(rep.Issues) != 0 {
			t.Fatalf("signed_mismatch must not report unverifiable issues, got %+v", rep.Issues)
		}
		if rep.SignedMismatch == nil || rep.SignedMismatch.FirstDiffOffset == nil || *rep.SignedMismatch.FirstDiffOffset != int64(len(payload)-1) {
			t.Fatalf("expected FirstDiffOffset=%d, got %+v", len(payload)-1, rep.SignedMismatch)
		}
		if rep.FileComparison == nil || rep.FileComparison.ByteEqual {
			t.Fatalf("expected ByteEqual=false in FileComparison, got %+v", rep.FileComparison)
		}
	})

	t.Run("signed mismatch with shared local artifact", func(t *testing.T) {
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA:   attAPath,
			KeyPathA:           pubAPath,
			AttestationPathB:   attBDivPath,
			KeyPathB:           pubBPath,
			SharedArtifactPath: artAPath,
		})
		if rep.Verdict != speculum.VerdictSignedMismatch || rep.Status != speculum.StatusAttention {
			t.Fatalf("got verdict=%s status=%s, want signed_mismatch/attention", rep.Verdict, rep.Status)
		}
		if len(rep.FileChecks) != 2 || !rep.FileChecks[0].MatchesAttested || rep.FileChecks[1].MatchesAttested {
			t.Fatalf("expected shared file to match A only, got %+v", rep.FileChecks)
		}
	})

	t.Run("unverifiable when shared local artifact matches neither divergent attestation", func(t *testing.T) {
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA:   attAPath,
			KeyPathA:           pubAPath,
			AttestationPathB:   attBDivPath,
			KeyPathB:           pubBPath,
			SharedArtifactPath: artPostTamperPath,
			RequireFiles:       true,
		})
		assertUnverifiable(t, rep, speculum.ReasonArtifactFileMismatch)
		if len(rep.FileChecks) != 2 || rep.FileChecks[0].MatchesAttested || rep.FileChecks[1].MatchesAttested {
			t.Fatalf("expected both file checks false, got %+v", rep.FileChecks)
		}
	})

	t.Run("unverifiable on same signer", func(t *testing.T) {
		rep := speculum.Compare(speculum.CompareOptions{
			AttestationA: &attA, KeyA: pubA.Public,
			AttestationB: &attA, KeyB: pubA.Public,
		})
		assertUnverifiable(t, rep, speculum.ReasonSameSigner)
	})

	t.Run("unverifiable on wrong source revision", func(t *testing.T) {
		rep := speculum.Compare(speculum.CompareOptions{
			AttestationA: &attA, KeyA: pubA.Public,
			AttestationB: &attBWrongSource, KeyB: pubB.Public,
		})
		assertUnverifiable(t, rep, speculum.ReasonSourceRevisionMismatch)
	})

	t.Run("unverifiable on wrong recipe digest", func(t *testing.T) {
		rep := speculum.Compare(speculum.CompareOptions{
			AttestationA: &attA, KeyA: pubA.Public,
			AttestationB: &attBWrongRecipe, KeyB: pubB.Public,
		})
		assertUnverifiable(t, rep, speculum.ReasonRecipeDigestMismatch)
	})

	t.Run("unverifiable on expected source and recipe mismatch", func(t *testing.T) {
		rep := speculum.Compare(speculum.CompareOptions{
			AttestationA:           &attA,
			KeyA:                   pubA.Public,
			AttestationB:           &attB,
			KeyB:                   pubB.Public,
			ExpectedSourceRevision: "git:other",
			ExpectedRecipeFile:     otherRecipePath,
		})
		assertUnverifiable(t, rep, speculum.ReasonExpectedSourceMismatch)
		if !containsReason(rep.Issues, speculum.ReasonExpectedRecipeMismatch) {
			t.Fatalf("expected ReasonExpectedRecipeMismatch in %+v", rep.Issues)
		}
	})

	t.Run("unverifiable on local file mismatch after signing", func(t *testing.T) {
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA: attAPath, KeyPathA: pubAPath,
			AttestationPathB: attBPath, KeyPathB: pubBPath,
			ArtifactPathA: artAPath, ArtifactPathB: artPostTamperPath,
		})
		assertUnverifiable(t, rep, speculum.ReasonArtifactFileMismatch)
	})

	t.Run("unverifiable on missing artifact file", func(t *testing.T) {
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA: attAPath, KeyPathA: pubAPath,
			AttestationPathB: attBPath, KeyPathB: pubBPath,
			ArtifactPathA: artAPath, ArtifactPathB: filepath.Join(dir, "nope.bin"),
		})
		assertUnverifiable(t, rep, speculum.ReasonArtifactFileMissing)
	})

	t.Run("unverifiable when require-files set without files", func(t *testing.T) {
		rep := speculum.Compare(speculum.CompareOptions{
			AttestationA: &attA, KeyA: pubA.Public,
			AttestationB: &attB, KeyB: pubB.Public,
			RequireFiles: true,
		})
		assertUnverifiable(t, rep, speculum.ReasonMissingData)
	})

	t.Run("unverifiable on malformed JSON attestation", func(t *testing.T) {
		badPath := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badPath, []byte(`{not-json`), 0o644); err != nil {
			t.Fatal(err)
		}
		rep := speculum.CompareFiles(speculum.CompareFilesOptions{
			AttestationPathA: attAPath, KeyPathA: pubAPath,
			AttestationPathB: badPath, KeyPathB: pubBPath,
		})
		assertUnverifiable(t, rep, speculum.ReasonInvalidJSON)
	})
}

func TestRunDemo(t *testing.T) {
	res, err := speculum.RunDemo()
	if err != nil {
		t.Fatalf("RunDemo: %v", err)
	}
	if res.Reproduced.Verdict != speculum.VerdictReproduced || res.Reproduced.Status != speculum.StatusOK {
		t.Fatalf("unexpected reproduced demo summary: %+v", res.Reproduced)
	}
	if res.SignedMismatch.Verdict != speculum.VerdictSignedMismatch || res.SignedMismatch.Status != speculum.StatusAttention {
		t.Fatalf("unexpected signed_mismatch demo summary: %+v", res.SignedMismatch)
	}
	if len(res.NegativeChecks) < 6 {
		t.Fatalf("expected >= 6 negative checks, got %d", len(res.NegativeChecks))
	}
	for _, nc := range res.NegativeChecks {
		if !nc.Passed {
			t.Fatalf("demo negative check failed: %+v", nc)
		}
	}
}

func assertUnverifiable(t *testing.T, rep speculum.ComparisonReport, want speculum.ReasonCode) {
	t.Helper()
	if rep.Verdict != speculum.VerdictUnverifiable || rep.Status != speculum.StatusError {
		t.Fatalf("got verdict=%s status=%s, want unverifiable/error (issues=%+v)", rep.Verdict, rep.Status, rep.Issues)
	}
	if rep.SignedMismatch != nil {
		t.Fatalf("unverifiable report must not populate SignedMismatch")
	}
	if !containsReason(rep.Issues, want) {
		t.Fatalf("expected reason %s in %+v", want, rep.Issues)
	}
}

func containsReason(issues []speculum.Issue, code speculum.ReasonCode) bool {
	for _, iss := range issues {
		if iss.Code == code {
			return true
		}
	}
	return false
}

func TestSymlinksRejectedAcrossReadsAndWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 19, 0, 0, 0, time.UTC)

	privA, pubA, err := speculum.GenerateKeyPair("alpha", now)
	if err != nil {
		t.Fatal(err)
	}
	privB, pubB, err := speculum.GenerateKeyPair("beta", now)
	if err != nil {
		t.Fatal(err)
	}

	privAPath := filepath.Join(dir, "a.priv.json")
	pubAPath := filepath.Join(dir, "a.pub.json")
	privBPath := filepath.Join(dir, "b.priv.json")
	pubBPath := filepath.Join(dir, "b.pub.json")
	if err := speculum.WriteKeyPair(privAPath, pubAPath, privA, pubA, false); err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteKeyPair(privBPath, pubBPath, privB, pubB, false); err != nil {
		t.Fatal(err)
	}

	realArt := filepath.Join(dir, "real-artifact.bin")
	if err := os.WriteFile(realArt, []byte("real-binary-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	realRecipe := filepath.Join(dir, "real-recipe.txt")
	if err := os.WriteFile(realRecipe, []byte("go build -trimpath\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	artLink := filepath.Join(dir, "artifact-link.bin")
	if err := os.Symlink(realArt, artLink); err != nil {
		t.Fatal(err)
	}
	recipeLink := filepath.Join(dir, "recipe-link.txt")
	if err := os.Symlink(realRecipe, recipeLink); err != nil {
		t.Fatal(err)
	}
	pubLink := filepath.Join(dir, "pub-link.json")
	if err := os.Symlink(pubAPath, pubLink); err != nil {
		t.Fatal(err)
	}

	// HashFile and CompareFilesStreaming reject symlinks.
	if _, err := speculum.HashFile(artLink); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("HashFile(symlink) err = %v, want ErrInvalidInput", err)
	}
	if _, err := speculum.CompareFilesStreaming(realArt, artLink); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("CompareFilesStreaming(real, symlink) err = %v, want ErrInvalidInput", err)
	}
	if _, err := speculum.CompareFilesStreaming(artLink, realArt); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("CompareFilesStreaming(symlink, real) err = %v, want ErrInvalidInput", err)
	}

	// AttestFile rejects symlink artifact and symlink recipe.
	if _, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privA.Identity, ArtifactPath: artLink, SourceRevision: "git:123", RecipeFile: realRecipe, Now: now,
	}); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("AttestFile(symlink artifact) err = %v, want ErrInvalidInput", err)
	}
	if _, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privA.Identity, ArtifactPath: realArt, SourceRevision: "git:123", RecipeFile: recipeLink, Now: now,
	}); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("AttestFile(symlink recipe) err = %v, want ErrInvalidInput", err)
	}

	// Valid attestations for realArt.
	attA, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privA.Identity, ArtifactPath: realArt, SourceRevision: "git:123", RecipeFile: realRecipe, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attB, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privB.Identity, ArtifactPath: realArt, SourceRevision: "git:123", RecipeFile: realRecipe, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attAPath := filepath.Join(dir, "att-a.json")
	attBPath := filepath.Join(dir, "att-b.json")
	if err := speculum.WriteAttestation(attAPath, attA, false); err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteAttestation(attBPath, attB, false); err != nil {
		t.Fatal(err)
	}

	// VerifySingleFile rejects symlink artifact, symlink recipe, and symlink key.
	if rep := speculum.VerifySingleFile(speculum.VerifySingleOptions{
		AttestationPath: attAPath, KeyPath: pubAPath, ArtifactPath: artLink,
	}); rep.Verified || !containsReason(rep.Issues, speculum.ReasonInvalidInput) {
		t.Fatalf("VerifySingleFile(symlink artifact) = %+v, want invalid_input", rep)
	}
	if rep := speculum.VerifySingleFile(speculum.VerifySingleOptions{
		AttestationPath: attAPath, KeyPath: pubAPath, ExpectedRecipeFile: recipeLink,
	}); rep.Verified || !containsReason(rep.Issues, speculum.ReasonInvalidInput) {
		t.Fatalf("VerifySingleFile(symlink recipe) = %+v, want invalid_input", rep)
	}
	if _, err := speculum.LoadPublicKey(pubLink); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("LoadPublicKey(symlink) err = %v, want ErrInvalidInput", err)
	}

	// CompareFiles rejects symlink artifact in two-file and shared modes.
	assertUnverifiable(t, speculum.CompareFiles(speculum.CompareFilesOptions{
		AttestationPathA: attAPath, KeyPathA: pubAPath,
		AttestationPathB: attBPath, KeyPathB: pubBPath,
		ArtifactPathA: realArt, ArtifactPathB: artLink,
	}), speculum.ReasonInvalidInput)
	assertUnverifiable(t, speculum.CompareFiles(speculum.CompareFilesOptions{
		AttestationPathA: attAPath, KeyPathA: pubAPath,
		AttestationPathB: attBPath, KeyPathB: pubBPath,
		SharedArtifactPath: artLink,
	}), speculum.ReasonInvalidInput)

	// WriteKeyPair refuses to follow a symlink even with force=true, preserving target.
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	privLink := filepath.Join(dir, "priv-link.json")
	if err := os.Symlink(victim, privLink); err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteKeyPair(privLink, filepath.Join(dir, "new.pub.json"), privA, pubA, true); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("WriteKeyPair(symlink, force=true) err = %v, want ErrInvalidInput", err)
	}
	gotVictim, err := os.ReadFile(victim)
	if err != nil || string(gotVictim) != "untouched" {
		t.Fatalf("symlink target was modified: %q err=%v", string(gotVictim), err)
	}
}

func TestKeygenPreExisting0644AndAliasSafety(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 19, 30, 0, 0, time.UTC)
	priv, pub, err := speculum.GenerateKeyPair("alpha", now)
	if err != nil {
		t.Fatal(err)
	}

	existing := filepath.Join(dir, "preexisting.json")
	if err := os.WriteFile(existing, []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "out.pub.json")

	// Without force, pre-existing 0644 file is refused and contents preserved.
	if err := speculum.WriteKeyPair(existing, pubPath, priv, pub, false); !errors.Is(err, speculum.ErrFileExists) {
		t.Fatalf("WriteKeyPair existing err = %v, want ErrFileExists", err)
	}
	raw, err := os.ReadFile(existing)
	if err != nil || string(raw) != "keep-me" {
		t.Fatalf("pre-existing file overwritten: %q err=%v", string(raw), err)
	}

	// With force, atomic replacement enforces 0600 (never inherits 0644).
	if err := speculum.WriteKeyPair(existing, pubPath, priv, pub, true); err != nil {
		t.Fatalf("WriteKeyPair force=true: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(existing)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("forced private key mode = %o, want 0600", got)
		}
	}

	// Relative vs absolute path aliasing must be rejected.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(cwd, filepath.Join(dir, "alias.json"))
	if err == nil {
		abs := filepath.Join(dir, "alias.json")
		if err := speculum.WriteKeyPair(rel, abs, priv, pub, false); !errors.Is(err, speculum.ErrInvalidInput) {
			t.Fatalf("WriteKeyPair rel/abs alias err = %v, want ErrInvalidInput", err)
		}
	}
}

func TestDuplicateAndCaseVariantJSONKeysRejected(t *testing.T) {
	dir := t.TempDir()

	dupPub := filepath.Join(dir, "dup-pub.json")
	if err := os.WriteFile(dupPub, []byte(`{"schema":"speculum/public-key/v1","Schema":"speculum/public-key/v1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := speculum.LoadPublicKey(dupPub); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("case-variant duplicate top-level key err = %v, want ErrInvalidInput", err)
	}

	nestedDup := filepath.Join(dir, "nested-dup.json")
	if err := os.WriteFile(nestedDup, []byte(`{"schema":"speculum/attestation-envelope/v1","payload":{"source_revision":"good","Source_Revision":"evil"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := speculum.LoadAttestation(nestedDup); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("case-variant duplicate nested key err = %v, want ErrInvalidInput", err)
	}
}

func TestVerifyAndCompareRejectBlankOptionalInputs(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 13, 20, 0, 0, 0, time.UTC)

	privA, pubA, err := speculum.GenerateKeyPair("alpha", now)
	if err != nil {
		t.Fatal(err)
	}
	pubAPath := filepath.Join(dir, "a.pub.json")
	if err := speculum.WriteKeyPair(filepath.Join(dir, "a.priv.json"), pubAPath, privA, pubA, false); err != nil {
		t.Fatal(err)
	}
	artPath := filepath.Join(dir, "app.bin")
	if err := os.WriteFile(artPath, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipePath := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(recipePath, []byte("go build\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	attA, err := speculum.AttestFile(speculum.AttestOptions{
		Identity: privA.Identity, ArtifactPath: artPath, SourceRevision: "git:abc", RecipeFile: recipePath, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attAPath := filepath.Join(dir, "att-a.json")
	if err := speculum.WriteAttestation(attAPath, attA, false); err != nil {
		t.Fatal(err)
	}

	blankCases := []struct {
		name string
		opts speculum.VerifySingleOptions
	}{
		{"blank artifact", speculum.VerifySingleOptions{AttestationPath: attAPath, KeyPath: pubAPath, ArtifactPath: " "}},
		{"blank expect-recipe-digest", speculum.VerifySingleOptions{AttestationPath: attAPath, KeyPath: pubAPath, ExpectedRecipeDigest: " "}},
		{"blank expect-recipe-file", speculum.VerifySingleOptions{AttestationPath: attAPath, KeyPath: pubAPath, ExpectedRecipeFile: " "}},
		{"blank expect-source", speculum.VerifySingleOptions{AttestationPath: attAPath, KeyPath: pubAPath, ExpectedSourceRevision: " "}},
	}
	for _, tc := range blankCases {
		t.Run(tc.name, func(t *testing.T) {
			rep := speculum.VerifySingleFile(tc.opts)
			if rep.Verified {
				t.Fatalf("VerifySingleFile(%s) unexpectedly verified", tc.name)
			}
			if !containsReason(rep.Issues, speculum.ReasonInvalidInput) {
				t.Fatalf("expected invalid_input in %+v", rep.Issues)
			}
		})
	}
}
