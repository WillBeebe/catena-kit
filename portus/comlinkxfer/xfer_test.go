//go:build darwin || linux

package comlinkxfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/portus"
	"github.com/WillBeebe/catena-kit/portus/grant"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

type testIdentity struct {
	key    nex.Identity
	pub    nex.Public
	cred   circuit.Credential
	number string
}

type localMesh struct {
	dir    string
	issuer nex.Identity
	roots  map[string]string
	peers  []testIdentity
}

func newLocalMesh(t *testing.T, count int) *localMesh {
	t.Helper()
	// Keep Unix socket path short for macOS sockaddr_un limits.
	dir, err := os.MkdirTemp("/tmp", "pxfer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	issuer, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	m := &localMesh{dir: dir, issuer: issuer}
	for i := range count {
		key, err := circuit.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := key.Public()
		if err != nil {
			t.Fatal(err)
		}
		num := fmt.Sprintf("pxfer000%0120d", i)
		cred, err := circuit.Mint(issuer, num, pub)
		if err != nil {
			t.Fatal(err)
		}
		if m.roots == nil {
			m.roots = map[string]string{"pxfer000": base64.StdEncoding.EncodeToString(cred.Mother)}
		}
		m.peers = append(m.peers, testIdentity{key: key, pub: pub, cred: cred, number: num})
	}
	return m
}

func (m *localMesh) connectPhone(t *testing.T, idx int) (*handset.Phone, chan handset.Event) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var others []string
	for i, p := range m.peers {
		if i != idx {
			others = append(others, p.number)
		}
	}
	cfg := handset.Config{
		Identity:   m.peers[idx].key,
		Credential: m.peers[idx].cred,
		Roots:      m.roots,
		Local:      &handset.LocalConfig{Dir: m.dir, Peers: others, Only: true},
	}
	evCh := make(chan handset.Event, 32)
	phone, err := handset.ConnectWithOptions(ctx, cfg, "", "", "",
		func(e handset.Event) {
			select {
			case evCh <- e:
			default:
			}
		}, handset.ConnectOptions{MaxCalls: 8})
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("private Unix sockets unavailable: %v", err)
	}
	if err != nil {
		t.Fatalf("handset.ConnectWithOptions(%d): %v", idx, err)
	}
	t.Cleanup(phone.Close)
	return phone, evCh
}

func dialAndAnswer(t *testing.T, caller *handset.Phone, callerEv chan handset.Event, callee *handset.Phone, calleeEv chan handset.Event) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	call, err := caller.Dial(ctx, callee.Config.Credential.Number)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	waitEvent := func(ch chan handset.Event, wantType string) {
		t.Helper()
		for {
			select {
			case ev := <-ch:
				if ev.Call == call && ev.Type == wantType {
					return
				}
			case <-ctx.Done():
				t.Fatalf("timed out waiting for %s on call %s", wantType, call)
			}
		}
	}
	waitEvent(calleeEv, "ring")
	if err := callee.Act(ctx, call, "answer", ""); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	waitEvent(callerEv, "answer")
	return call
}

func makeRandomBytes(t *testing.T, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

func mustIssuer(t *testing.T) (nex.Identity, nex.Public) {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func issueAndStoreGrant(
	t *testing.T,
	issuer nex.Identity,
	store *grant.GrantStore,
	peerID, swarmID, taskName, slot string,
	gen uint64,
	fence, shaHex string,
	size int64,
	exp time.Time,
) grant.SignedGrant {
	t.Helper()
	sg, err := grant.Sign(issuer, grant.Grant{
		Peer:            peerID,
		SwarmID:         swarmID,
		TaskName:        taskName,
		Slot:            slot,
		LeaseGeneration: gen,
		FenceToken:      fence,
		SHA256:          shaHex,
		Size:            size,
		ExpiresAt:       exp,
	})
	if err != nil {
		t.Fatalf("grant.Sign: %v", err)
	}
	if err := store.Put(sg); err != nil {
		t.Fatalf("store.Put: %v", err)
	}
	return sg
}

func TestComlinkXferV2BinaryFullTransfer(t *testing.T) {
	mesh := newLocalMesh(t, 2)
	senderPhone, senderEv := mesh.connectPhone(t, 0)
	recvPhone, recvEv := mesh.connectPhone(t, 1)
	call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)

	issuerID, issuerPub := mustIssuer(t)
	tmp := t.TempDir()
	store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}

	var servedProto atomic.Value
	sender, err := NewEndpoint(senderPhone, Options{
		StageDir:       filepath.Join(tmp, "stage"),
		Store:          store,
		TrustedIssuers: []nex.Public{issuerPub},
		OnServeRange: func(protocol string, _ grant.SignedGrant, _ int64, _ int) {
			servedProto.Store(protocol)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })

	receiver, err := NewEndpoint(recvPhone, Options{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })

	if err := sender.BindPeer(call, mesh.peers[1].pub, true); err != nil {
		t.Fatalf("sender.BindPeer: %v", err)
	}
	if err := receiver.BindPeer(call, mesh.peers[0].pub, true); err != nil {
		t.Fatalf("receiver.BindPeer: %v", err)
	}

	payload := makeRandomBytes(t, 600<<10)
	shaHex, size, err := sender.StageArtifact(payload)
	if err != nil {
		t.Fatal(err)
	}
	sg := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-1", "task-v2", "output", 1, "fence-v2-1", shaHex, size, time.Now().UTC().Add(time.Hour))

	dest := filepath.Join(tmp, "recv", "artifact.bin")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, err := receiver.Receive(ctx, sender.LocalPeerID(), sg, dest, ReceiveOptions{Protocol: ProtocolAuto})
	if err != nil {
		t.Fatalf("Receive(v2-binary): %v", err)
	}
	if res.ProtocolUsed != CapabilityV2Binary || res.FallbackFromV2 || res.SHA256 != shaHex || res.WrittenBytes != size || res.ResumedBytes != 0 {
		t.Fatalf("unexpected v2 result: %+v", res)
	}
	if got := servedProto.Load(); got != CapabilityV2Binary {
		t.Fatalf("server saw protocol %v, want %s", got, CapabilityV2Binary)
	}
	gotBytes, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("received payload mismatch: err=%v len=%d", err, len(gotBytes))
	}
	if senderPhone.DroppedDataCount() != 0 || recvPhone.DroppedDataCount() != 0 {
		t.Fatalf("dropped frames: sender=%d recv=%d", senderPhone.DroppedDataCount(), recvPhone.DroppedDataCount())
	}
}

func TestComlinkXferV1RangeFallbackWhenV2Disabled(t *testing.T) {
	mesh := newLocalMesh(t, 2)
	senderPhone, senderEv := mesh.connectPhone(t, 0)
	recvPhone, recvEv := mesh.connectPhone(t, 1)
	call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)

	issuerID, issuerPub := mustIssuer(t)
	tmp := t.TempDir()
	store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}

	sender, err := NewEndpoint(senderPhone, Options{
		StageDir:       filepath.Join(tmp, "stage"),
		Store:          store,
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })

	receiver, err := NewEndpoint(recvPhone, Options{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })

	// Bind with enableV2=false so binary data channel v2 is NOT enabled.
	if err := sender.BindPeer(call, mesh.peers[1].pub, false); err != nil {
		t.Fatal(err)
	}
	if err := receiver.BindPeer(call, mesh.peers[0].pub, false); err != nil {
		t.Fatal(err)
	}

	payload := makeRandomBytes(t, 100<<10)
	shaHex, size, err := sender.StageArtifact(payload)
	if err != nil {
		t.Fatal(err)
	}
	sg := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-1", "task-v1", "output", 1, "fence-v1-1", shaHex, size, time.Now().UTC().Add(time.Hour))

	dest := filepath.Join(tmp, "recv", "v1.bin")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// ProtocolV2Only must fail closed when v2 binary channel is disabled.
	if _, err := receiver.Receive(ctx, sender.LocalPeerID(), sg, dest, ReceiveOptions{Protocol: ProtocolV2Only}); !errors.Is(err, ErrV2Unavailable) {
		t.Fatalf("ProtocolV2Only err = %v, want ErrV2Unavailable", err)
	}

	// ProtocolAuto cleanly uses portus/v1-range.
	res, err := receiver.Receive(ctx, sender.LocalPeerID(), sg, dest, ReceiveOptions{Protocol: ProtocolAuto})
	if err != nil {
		t.Fatalf("Receive(v1-range): %v", err)
	}
	if res.ProtocolUsed != CapabilityV1Range || res.SHA256 != shaHex {
		t.Fatalf("unexpected v1 result: %+v", res)
	}
	gotBytes, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("v1 payload mismatch: err=%v len=%d", err, len(gotBytes))
	}
}

func TestComlinkXferV2ToV1MidTransferResume(t *testing.T) {
	t.Run("explicit_interrupt_then_v1_resume_same_part", func(t *testing.T) {
		mesh := newLocalMesh(t, 2)
		senderPhone, senderEv := mesh.connectPhone(t, 0)
		recvPhone, recvEv := mesh.connectPhone(t, 1)
		call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)

		issuerID, issuerPub := mustIssuer(t)
		tmp := t.TempDir()
		store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{
			TrustedIssuers: []nex.Public{issuerPub},
		})
		if err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		var v1Offsets []int64
		sender, err := NewEndpoint(senderPhone, Options{
			StageDir:       filepath.Join(tmp, "stage"),
			Store:          store,
			TrustedIssuers: []nex.Public{issuerPub},
			OnServeRange: func(protocol string, _ grant.SignedGrant, offset int64, _ int) {
				if protocol == CapabilityV1Range {
					mu.Lock()
					v1Offsets = append(v1Offsets, offset)
					mu.Unlock()
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sender.Close() })

		receiver, err := NewEndpoint(recvPhone, Options{
			TrustedIssuers: []nex.Public{issuerPub},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = receiver.Close() })

		if err := sender.BindPeer(call, mesh.peers[1].pub, true); err != nil {
			t.Fatal(err)
		}
		if err := receiver.BindPeer(call, mesh.peers[0].pub, true); err != nil {
			t.Fatal(err)
		}

		payload := makeRandomBytes(t, 640<<10)
		shaHex, size, err := sender.StageArtifact(payload)
		if err != nil {
			t.Fatal(err)
		}
		sg := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-resume", "task-v2-v1", "output", 1, "fence-r1", shaHex, size, time.Now().UTC().Add(time.Hour))

		dest := filepath.Join(tmp, "recv", "resumed.bin")
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()

		// Phase 1: transfer first 300 KiB over CLKD\x02 portus/v2-binary.
		const splitAt = 300 << 10
		first, err := receiver.Receive(ctx, sender.LocalPeerID(), sg, dest, ReceiveOptions{
			Protocol: ProtocolV2Only,
			Transfer: portus.Options{MaxBytes: splitAt},
		})
		if !errors.Is(err, portus.ErrInterrupted) || first.ProtocolUsed != CapabilityV2Binary || first.WrittenBytes != splitAt {
			t.Fatalf("phase 1 v2: res=%+v err=%v", first, err)
		}

		// Verify .portus-<hash>.part exists with exact 300 KiB.
		partPath := filepath.Join(filepath.Dir(dest), portus.PartialFilename(filepath.Base(dest), sg.Approval()))
		if info, statErr := os.Lstat(partPath); statErr != nil || info.Size() != splitAt {
			t.Fatalf("expected .part size %d, got info=%v err=%v", splitAt, info, statErr)
		}

		// Disable binary data channel v2 on both sides so resume must use portus/v1-range.
		senderPhone.EnableBinaryDataChannel(call, false)
		recvPhone.EnableBinaryDataChannel(call, false)
		if err := sender.BindPeer(call, mesh.peers[1].pub, false); err != nil {
			t.Fatal(err)
		}
		if err := receiver.BindPeer(call, mesh.peers[0].pub, false); err != nil {
			t.Fatal(err)
		}

		// Phase 2: resume seamlessly via portus/v1-range using identical SignedGrant & .part.
		second, err := receiver.Receive(ctx, sender.LocalPeerID(), sg, dest, ReceiveOptions{
			Protocol: ProtocolAuto,
		})
		if err != nil {
			t.Fatalf("phase 2 v1 resume: %v", err)
		}
		if second.ProtocolUsed != CapabilityV1Range || second.ResumedBytes != splitAt || second.WrittenBytes != size-splitAt || second.SHA256 != shaHex {
			t.Fatalf("unexpected phase 2 result: %+v", second)
		}
		mu.Lock()
		if len(v1Offsets) == 0 {
			mu.Unlock()
			t.Fatal("expected v1-range requests during phase 2")
		}
		for _, off := range v1Offsets {
			if off < splitAt {
				mu.Unlock()
				t.Fatalf("v1-range re-fetched already staged offset %d (< %d)", off, splitAt)
			}
		}
		mu.Unlock()
		gotBytes, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(gotBytes, payload) {
			t.Fatalf("v2->v1 resumed bytes mismatch: err=%v len=%d", err, len(gotBytes))
		}
		if _, err := os.Lstat(partPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("leftover .part after v2->v1 resume: %v", err)
		}
	})

	t.Run("single_call_automatic_mid_transfer_v2_to_v1_fallback", func(t *testing.T) {
		mesh := newLocalMesh(t, 2)
		senderPhone, senderEv := mesh.connectPhone(t, 0)
		recvPhone, recvEv := mesh.connectPhone(t, 1)
		call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)

		issuerID, issuerPub := mustIssuer(t)
		tmp := t.TempDir()
		store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{
			TrustedIssuers: []nex.Public{issuerPub},
		})
		if err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		var v2Count, v1Count int
		var v1MinOffset int64 = -1
		var killedV2 atomic.Bool
		sender, err := NewEndpoint(senderPhone, Options{
			StageDir:       filepath.Join(tmp, "stage"),
			Store:          store,
			TrustedIssuers: []nex.Public{issuerPub},
			RPCTimeout:     300 * time.Millisecond,
			OnServeRange: func(protocol string, _ grant.SignedGrant, offset int64, _ int) {
				mu.Lock()
				switch protocol {
				case CapabilityV2Binary:
					v2Count++
					// After serving the first 256 KiB block (offset 0), tear down CLKD\x02
					// on the second v2 request so ProtocolAuto automatically falls back to v1-range.
					if offset >= 256<<10 && killedV2.CompareAndSwap(false, true) {
						recvPhone.EnableBinaryDataChannel(call, false)
						senderPhone.EnableBinaryDataChannel(call, false)
					}
				case CapabilityV1Range:
					v1Count++
					if v1MinOffset < 0 || offset < v1MinOffset {
						v1MinOffset = offset
					}
				}
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sender.Close() })

		receiver, err := NewEndpoint(recvPhone, Options{
			TrustedIssuers: []nex.Public{issuerPub},
			RPCTimeout:     300 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = receiver.Close() })

		if err := sender.BindPeer(call, mesh.peers[1].pub, true); err != nil {
			t.Fatal(err)
		}
		if err := receiver.BindPeer(call, mesh.peers[0].pub, true); err != nil {
			t.Fatal(err)
		}

		payload := makeRandomBytes(t, 640<<10)
		shaHex, size, err := sender.StageArtifact(payload)
		if err != nil {
			t.Fatal(err)
		}
		sg := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-auto", "task-auto-fb", "output", 1, "fence-auto-1", shaHex, size, time.Now().UTC().Add(time.Hour))

		dest := filepath.Join(tmp, "recv", "auto-fallback.bin")
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()

		res, err := receiver.Receive(ctx, sender.LocalPeerID(), sg, dest, ReceiveOptions{Protocol: ProtocolAuto})
		if err != nil {
			t.Fatalf("auto mid-transfer fallback Receive: %v", err)
		}
		if !res.FallbackFromV2 || res.ProtocolUsed != CapabilityV1Range || res.ResumedBytes != 256<<10 || res.SHA256 != shaHex {
			t.Fatalf("unexpected auto-fallback result: %+v", res)
		}
		mu.Lock()
		if v2Count < 1 || v1Count < 1 || v1MinOffset < 256<<10 {
			mu.Unlock()
			t.Fatalf("expected v2 then v1>=256KiB, got v2=%d v1=%d v1MinOffset=%d", v2Count, v1Count, v1MinOffset)
		}
		mu.Unlock()
		gotBytes, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(gotBytes, payload) {
			t.Fatalf("auto-fallback bytes mismatch: err=%v len=%d", err, len(gotBytes))
		}
	})
}

func TestComlinkXferSenderRestartGrantStoreReload(t *testing.T) {
	mesh := newLocalMesh(t, 2)
	senderPhone1, senderEv1 := mesh.connectPhone(t, 0)
	recvPhone, recvEv := mesh.connectPhone(t, 1)
	call1 := dialAndAnswer(t, recvPhone, recvEv, senderPhone1, senderEv1)

	issuerID, issuerPub := mustIssuer(t)
	tmp := t.TempDir()
	stageDir := filepath.Join(tmp, "stage")
	storePath := filepath.Join(tmp, "state", "grants.json")

	store1, err := grant.OpenStore(storePath, grant.StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	sender1, err := NewEndpoint(senderPhone1, Options{
		StageDir:       stageDir,
		Store:          store1,
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}

	receiver, err := NewEndpoint(recvPhone, Options{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })

	if err := sender1.BindPeer(call1, mesh.peers[1].pub, true); err != nil {
		t.Fatal(err)
	}
	if err := receiver.BindPeer(call1, mesh.peers[0].pub, true); err != nil {
		t.Fatal(err)
	}

	payload := makeRandomBytes(t, 640<<10)
	shaHex, size, err := sender1.StageArtifact(payload)
	if err != nil {
		t.Fatal(err)
	}
	sg := issueAndStoreGrant(t, issuerID, store1, receiver.LocalPeerID(), "swm-restart", "task-restart", "output", 1, "fence-restart-1", shaHex, size, time.Now().UTC().Add(time.Hour))

	dest := filepath.Join(tmp, "recv", "restarted.bin")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// Transfer first 256 KiB before sender restarts.
	const firstBytes = 256 << 10
	part1, err := receiver.Receive(ctx, sender1.LocalPeerID(), sg, dest, ReceiveOptions{
		Protocol: ProtocolAuto,
		Transfer: portus.Options{MaxBytes: firstBytes},
	})
	if !errors.Is(err, portus.ErrInterrupted) || part1.WrittenBytes != firstBytes {
		t.Fatalf("pre-restart Receive: res=%+v err=%v", part1, err)
	}

	// Shut down sender 1 completely (process restart).
	_ = sender1.Close()
	senderPhone1.Close()

	// Boot sender 2: reload durable 0600 GrantStore from disk, open fresh Comlink handset & call.
	store2, err := grant.OpenStore(storePath, grant.StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatalf("GrantStore reload on sender restart: %v", err)
	}
	senderPhone2, senderEv2 := mesh.connectPhone(t, 0)
	var mu sync.Mutex
	var postRestartOffsets []int64
	sender2, err := NewEndpoint(senderPhone2, Options{
		StageDir:       stageDir,
		Store:          store2,
		TrustedIssuers: []nex.Public{issuerPub},
		OnServeRange: func(_ string, _ grant.SignedGrant, offset int64, _ int) {
			mu.Lock()
			postRestartOffsets = append(postRestartOffsets, offset)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender2.Close() })

	call2 := dialAndAnswer(t, recvPhone, recvEv, senderPhone2, senderEv2)
	if err := sender2.BindPeer(call2, mesh.peers[1].pub, true); err != nil {
		t.Fatal(err)
	}
	if err := receiver.BindPeer(call2, mesh.peers[0].pub, true); err != nil {
		t.Fatal(err)
	}

	// Resume from the exact same .part with the exact same SignedGrant.
	part2, err := receiver.Receive(ctx, sender2.LocalPeerID(), sg, dest, ReceiveOptions{
		Protocol: ProtocolAuto,
	})
	if err != nil {
		t.Fatalf("post-restart Receive: %v", err)
	}
	if part2.ResumedBytes != firstBytes || part2.WrittenBytes != size-firstBytes || part2.SHA256 != shaHex || part2.ProtocolUsed != CapabilityV2Binary {
		t.Fatalf("unexpected post-restart result: %+v", part2)
	}
	mu.Lock()
	for _, off := range postRestartOffsets {
		if off < firstBytes {
			mu.Unlock()
			t.Fatalf("post-restart sender served offset %d < %d", off, firstBytes)
		}
	}
	mu.Unlock()
	gotBytes, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("post-restart bytes mismatch: err=%v len=%d", err, len(gotBytes))
	}
}

func TestComlinkXferEvictedLeaseGenerationAndSecurity(t *testing.T) {
	mesh := newLocalMesh(t, 2)
	senderPhone, senderEv := mesh.connectPhone(t, 0)
	recvPhone, recvEv := mesh.connectPhone(t, 1)
	call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)

	issuerID, issuerPub := mustIssuer(t)
	tmp := t.TempDir()
	stageDir := filepath.Join(tmp, "stage")
	storePath := filepath.Join(tmp, "state", "grants.json")

	store, err := grant.OpenStore(storePath, grant.StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}

	var v1Attempted atomic.Bool
	sender, err := NewEndpoint(senderPhone, Options{
		StageDir:       stageDir,
		Store:          store,
		TrustedIssuers: []nex.Public{issuerPub},
		OnServeRange: func(protocol string, _ grant.SignedGrant, _ int64, _ int) {
			if protocol == CapabilityV1Range {
				v1Attempted.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })

	receiver, err := NewEndpoint(recvPhone, Options{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })

	if err := sender.BindPeer(call, mesh.peers[1].pub, true); err != nil {
		t.Fatal(err)
	}
	if err := receiver.BindPeer(call, mesh.peers[0].pub, true); err != nil {
		t.Fatal(err)
	}

	payload := makeRandomBytes(t, 512<<10)
	shaHex, size, err := sender.StageArtifact(payload)
	if err != nil {
		t.Fatal(err)
	}
	sgGen1 := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-evict", "task-lease", "output", 1, "fence-g1", shaHex, size, time.Now().UTC().Add(time.Hour))

	dest := filepath.Join(tmp, "recv", "evicted.bin")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// Pull first 256 KiB under gen 1.
	if _, err := receiver.Receive(ctx, sender.LocalPeerID(), sgGen1, dest, ReceiveOptions{
		Protocol: ProtocolAuto,
		Transfer: portus.Options{MaxBytes: 256 << 10},
	}); !errors.Is(err, portus.ErrInterrupted) {
		t.Fatalf("first pull err = %v, want ErrInterrupted", err)
	}

	// Evict lease generation 1 -> resume must fail with grant.ErrLeaseEvicted and NOT fall back to v1!
	if err := store.EvictGeneration("swm-evict", "task-lease", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Receive(ctx, sender.LocalPeerID(), sgGen1, dest, ReceiveOptions{Protocol: ProtocolAuto}); !errors.Is(err, grant.ErrLeaseEvicted) {
		t.Fatalf("evicted gen1 Receive err = %v, want grant.ErrLeaseEvicted", err)
	}
	if v1Attempted.Load() {
		t.Fatal("evicted lease generation must not trigger v1 fallback")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dest unexpectedly published after lease eviction: %v", err)
	}

	// Fresh gen-2 grant for the same artifact succeeds and finishes seamlessly.
	sgGen2 := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-evict", "task-lease", "output", 2, "fence-g2", shaHex, size, time.Now().UTC().Add(time.Hour))
	res2, err := receiver.Receive(ctx, sender.LocalPeerID(), sgGen2, dest, ReceiveOptions{Protocol: ProtocolAuto})
	if err != nil || res2.SHA256 != shaHex {
		t.Fatalf("gen2 Receive: %+v, %v", res2, err)
	}

	// Fence revocation is also rejected over the wire with grant.ErrLeaseEvicted.
	sgFence := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-evict", "task-fence", "output", 1, "fence-revoke-me", shaHex, size, time.Now().UTC().Add(time.Hour))
	if err := store.RevokeFence("fence-revoke-me"); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Receive(ctx, sender.LocalPeerID(), sgFence, filepath.Join(tmp, "recv", "fence.bin"), ReceiveOptions{Protocol: ProtocolAuto}); !errors.Is(err, grant.ErrLeaseEvicted) {
		t.Fatalf("revoked fence err = %v, want grant.ErrLeaseEvicted", err)
	}

	// Grant issued for a different peer fails closed locally and remotely.
	sgOtherPeer, err := grant.Sign(issuerID, grant.Grant{
		Peer:            "other-peer-id",
		SwarmID:         "swm-evict",
		TaskName:        "task-other",
		Slot:            "output",
		LeaseGeneration: 1,
		FenceToken:      "fence-other",
		SHA256:          shaHex,
		Size:            size,
		ExpiresAt:       time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Receive(ctx, sender.LocalPeerID(), sgOtherPeer, filepath.Join(tmp, "recv", "other.bin"), ReceiveOptions{Protocol: ProtocolAuto}); !errors.Is(err, grant.ErrUnauthorized) {
		t.Fatalf("wrong-peer grant err = %v, want grant.ErrUnauthorized", err)
	}
}

func TestComlinkXferPostLinkNlink2Recovery(t *testing.T) {
	mesh := newLocalMesh(t, 2)
	senderPhone, senderEv := mesh.connectPhone(t, 0)
	recvPhone, recvEv := mesh.connectPhone(t, 1)
	call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)

	issuerID, issuerPub := mustIssuer(t)
	tmp := t.TempDir()
	store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}

	var serveCalled atomic.Bool
	sender, err := NewEndpoint(senderPhone, Options{
		StageDir:       filepath.Join(tmp, "stage"),
		Store:          store,
		TrustedIssuers: []nex.Public{issuerPub},
		OnServeRange: func(string, grant.SignedGrant, int64, int) {
			serveCalled.Store(true)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })

	receiver, err := NewEndpoint(recvPhone, Options{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })

	if err := sender.BindPeer(call, mesh.peers[1].pub, true); err != nil {
		t.Fatal(err)
	}
	if err := receiver.BindPeer(call, mesh.peers[0].pub, true); err != nil {
		t.Fatal(err)
	}

	payload := makeRandomBytes(t, 128<<10)
	shaHex, size, err := sender.StageArtifact(payload)
	if err != nil {
		t.Fatal(err)
	}
	sg := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-crash", "task-nlink2", "output", 1, "fence-n2", shaHex, size, time.Now().UTC().Add(time.Hour))

	recvDir := filepath.Join(tmp, "recv")
	if _, err := portus.EnsurePrivateDirNoSymlink(recvDir); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(recvDir, "crashed.bin")
	part := filepath.Join(recvDir, portus.PartialFilename(filepath.Base(dest), sg.Approval()))
	if err := os.WriteFile(part, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(part, dest); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	res, err := receiver.Receive(ctx, sender.LocalPeerID(), sg, dest, ReceiveOptions{Protocol: ProtocolAuto})
	if err != nil {
		t.Fatalf("Nlink==2 Receive failed: %v", err)
	}
	if !res.AlreadyPublished || res.SHA256 != shaHex {
		t.Fatalf("unexpected recovery result: %+v", res)
	}
	if serveCalled.Load() {
		t.Fatal("sender must not be queried during Nlink==2 local crash recovery")
	}
	if _, err := os.Lstat(part); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("linked partial not removed: %v", err)
	}
	info, err := os.Lstat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); uint64(st.Nlink) != 1 {
		t.Fatalf("dest nlink = %d, want 1", st.Nlink)
	}
}

func TestComlinkXferConcurrentRace(t *testing.T) {
	mesh := newLocalMesh(t, 2)
	senderPhone, senderEv := mesh.connectPhone(t, 0)
	recvPhone, recvEv := mesh.connectPhone(t, 1)
	call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)

	issuerID, issuerPub := mustIssuer(t)
	tmp := t.TempDir()
	store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := NewEndpoint(senderPhone, Options{
		StageDir:       filepath.Join(tmp, "stage"),
		Store:          store,
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })

	receiver, err := NewEndpoint(recvPhone, Options{
		TrustedIssuers: []nex.Public{issuerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })

	if err := sender.BindPeer(call, mesh.peers[1].pub, true); err != nil {
		t.Fatal(err)
	}
	if err := receiver.BindPeer(call, mesh.peers[0].pub, true); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for i := range 6 {
		payload := makeRandomBytes(t, (128+i*32)<<10)
		shaHex, size, err := sender.StageArtifact(payload)
		if err != nil {
			t.Fatal(err)
		}
		sg := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-conc", fmt.Sprintf("task-%d", i), "output", uint64(i+1), fmt.Sprintf("fence-%d", i), shaHex, size, time.Now().UTC().Add(time.Hour))
		dest := filepath.Join(tmp, "recv", fmt.Sprintf("art-%d.bin", i))
		mode := ProtocolV2Only
		if i%2 == 1 {
			mode = ProtocolV1Only
		}
		wg.Add(1)
		go func(idx int, want []byte, g grant.SignedGrant, dst string, m ProtocolMode) {
			defer wg.Done()
			res, rErr := receiver.Receive(ctx, sender.LocalPeerID(), g, dst, ReceiveOptions{Protocol: m})
			if rErr != nil {
				t.Errorf("worker %d Receive: %v", idx, rErr)
				return
			}
			if res.SHA256 != g.SHA256 {
				t.Errorf("worker %d digest mismatch: %+v", idx, res)
				return
			}
			got, readErr := os.ReadFile(dst)
			if readErr != nil || !bytes.Equal(got, want) {
				t.Errorf("worker %d content mismatch: err=%v len=%d", idx, readErr, len(got))
			}
		}(i, payload, sg, dest, mode)
	}
	wg.Wait()
	if senderPhone.DroppedDataCount() != 0 || recvPhone.DroppedDataCount() != 0 {
		t.Fatalf("dropped frames under concurrency: sender=%d recv=%d", senderPhone.DroppedDataCount(), recvPhone.DroppedDataCount())
	}
}
