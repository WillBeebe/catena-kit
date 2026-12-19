//go:build darwin || linux

package comlinkxfer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/catena-kit/portus/grant"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/nexum/v3/nex"
)

type xferPair struct {
	mesh        *localMesh
	senderPhone *handset.Phone
	recvPhone   *handset.Phone
	call        string
}

func newXferPair(t *testing.T) xferPair {
	t.Helper()
	mesh := newLocalMesh(t, 2)
	senderPhone, senderEv := mesh.connectPhone(t, 0)
	recvPhone, recvEv := mesh.connectPhone(t, 1)
	call := dialAndAnswer(t, recvPhone, recvEv, senderPhone, senderEv)
	return xferPair{mesh: mesh, senderPhone: senderPhone, recvPhone: recvPhone, call: call}
}

// TestComlinkXferSameCallRebindInFlight pins the decision point where an
// in-flight RPC's reply is matched: a same-call BindPeer must never orphan
// live waiters (the gen-2 defect hung callers until RPCTimeout), while a torn
// down binary channel must fail its v2 waiters fast so ProtocolAuto falls back.
func TestComlinkXferSameCallRebindInFlight(t *testing.T) {
	cases := []struct {
		name         string
		mode         ProtocolMode
		bindV2       bool
		teardownV2   bool
		wantProto    string
		wantFallback bool
	}{
		{name: "v1_waiter_survives_rebind", mode: ProtocolV1Only, bindV2: false, wantProto: CapabilityV1Range},
		{name: "v2_waiter_survives_idempotent_rebind", mode: ProtocolV2Only, bindV2: true, wantProto: CapabilityV2Binary},
		{name: "v2_teardown_fails_fast_then_v1_fallback", mode: ProtocolAuto, bindV2: true, teardownV2: true, wantProto: CapabilityV1Range, wantFallback: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newXferPair(t)
			issuerID, issuerPub := mustIssuer(t)
			tmp := t.TempDir()
			store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{TrustedIssuers: []nex.Public{issuerPub}})
			if err != nil {
				t.Fatal(err)
			}

			serving := make(chan struct{})
			release := make(chan struct{})
			var blocked atomic.Bool
			sender, err := NewEndpoint(p.senderPhone, Options{
				StageDir:       filepath.Join(tmp, "stage"),
				Store:          store,
				TrustedIssuers: []nex.Public{issuerPub},
				OnServeRange: func(string, grant.SignedGrant, int64, int) {
					// Hold only the very first range response until the receiver rebinds.
					if blocked.CompareAndSwap(false, true) {
						close(serving)
						<-release
					}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sender.Close() })

			const rpcTimeout = 8 * time.Second
			receiver, err := NewEndpoint(p.recvPhone, Options{TrustedIssuers: []nex.Public{issuerPub}, RPCTimeout: rpcTimeout})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = receiver.Close() })

			senderPub, recvPub := p.mesh.peers[0].pub, p.mesh.peers[1].pub
			if err := sender.BindPeer(p.call, recvPub, tc.bindV2); err != nil {
				t.Fatal(err)
			}
			if err := receiver.BindPeer(p.call, senderPub, tc.bindV2); err != nil {
				t.Fatal(err)
			}

			payload := makeRandomBytes(t, 72<<10)
			shaHex, size, err := sender.StageArtifact(payload)
			if err != nil {
				t.Fatal(err)
			}
			sg := issueAndStoreGrant(t, issuerID, store, receiver.LocalPeerID(), "swm-rebind", "task-"+tc.name, "output", 1, "fence-"+tc.name, shaHex, size, time.Now().UTC().Add(time.Hour))
			dest := filepath.Join(tmp, "recv", "rebind.bin")

			type outcome struct {
				res ReceiveResult
				err error
			}
			done := make(chan outcome, 1)
			start := time.Now()
			go func() {
				res, err := receiver.Receive(t.Context(), sender.LocalPeerID(), sg, dest, ReceiveOptions{Protocol: tc.mode})
				done <- outcome{res, err}
			}()

			select {
			case <-serving:
			case <-time.After(rpcTimeout):
				close(release)
				t.Fatal("first range request never reached the sender")
			}
			// The receiver's waiter for the held request is now registered. Rebind
			// the SAME call (allocating a fresh peerBinding) while it is in flight.
			if tc.teardownV2 {
				p.recvPhone.EnableBinaryDataChannel(p.call, false)
				p.senderPhone.EnableBinaryDataChannel(p.call, false)
				if err := receiver.BindPeer(p.call, senderPub, false); err != nil {
					t.Fatal(err)
				}
				if err := sender.BindPeer(p.call, recvPub, false); err != nil {
					t.Fatal(err)
				}
			} else if err := receiver.BindPeer(p.call, senderPub, tc.bindV2); err != nil {
				t.Fatal(err)
			}
			close(release)

			var out outcome
			select {
			case out = <-done:
			case <-time.After(2 * rpcTimeout):
				t.Fatal("Receive hung after same-call rebind")
			}
			elapsed := time.Since(start)
			if out.err != nil {
				t.Fatalf("Receive after same-call rebind: %v (elapsed %s)", out.err, elapsed)
			}
			if elapsed >= rpcTimeout/2 {
				t.Fatalf("Receive took %s; an orphaned waiter waited on RPCTimeout %s", elapsed, rpcTimeout)
			}
			if out.res.ProtocolUsed != tc.wantProto || out.res.FallbackFromV2 != tc.wantFallback || out.res.SHA256 != shaHex {
				t.Fatalf("unexpected result: %+v", out.res)
			}
			got, err := os.ReadFile(dest)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch after rebind: err=%v len=%d", err, len(got))
			}
		})
	}
}

// TestComlinkXferEndpointIssuerAllowlistIsAuthoritative verifies that an
// endpoint restricted to [IssuerA] rejects IssuerB grants even when the shared
// GrantStore trusts both, and that an endpoint with no allowlist defers to the store.
func TestComlinkXferEndpointIssuerAllowlistIsAuthoritative(t *testing.T) {
	p := newXferPair(t)
	issuerA, pubA := mustIssuer(t)
	issuerB, pubB := mustIssuer(t)
	tmp := t.TempDir()
	stageDir := filepath.Join(tmp, "stage")
	store, err := grant.OpenStore(filepath.Join(tmp, "grants.json"), grant.StoreOptions{TrustedIssuers: []nex.Public{pubA, pubB}})
	if err != nil {
		t.Fatal(err)
	}

	var servedB atomic.Int32
	var served atomic.Int32
	record := func(_ string, sg grant.SignedGrant, _ int64, _ int) {
		served.Add(1)
		if sg.IssuerID == pubB.ID() {
			servedB.Add(1)
		}
	}
	restricted, err := NewEndpoint(p.senderPhone, Options{
		StageDir:       stageDir,
		Store:          store,
		TrustedIssuers: []nex.Public{pubA},
		OnServeRange:   record,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The receiver trusts both issuers, so local verification passes and the
	// sender's serve-side allowlist is the only gate under test.
	receiver, err := NewEndpoint(p.recvPhone, Options{TrustedIssuers: []nex.Public{pubA, pubB}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })

	senderPub, recvPub := p.mesh.peers[0].pub, p.mesh.peers[1].pub
	if err := restricted.BindPeer(p.call, recvPub, true); err != nil {
		t.Fatal(err)
	}
	if err := receiver.BindPeer(p.call, senderPub, true); err != nil {
		t.Fatal(err)
	}

	payload := makeRandomBytes(t, 64<<10)
	shaHex, size, err := restricted.StageArtifact(payload)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().UTC().Add(time.Hour)
	sgA := issueAndStoreGrant(t, issuerA, store, receiver.LocalPeerID(), "swm-trust", "task-a", "output", 1, "fence-a", shaHex, size, exp)
	sgB := issueAndStoreGrant(t, issuerB, store, receiver.LocalPeerID(), "swm-trust", "task-b", "output", 1, "fence-b", shaHex, size, exp)

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	for _, mode := range []ProtocolMode{ProtocolV2Only, ProtocolV1Only, ProtocolAuto} {
		destB := filepath.Join(tmp, "recv", "b.bin")
		if _, err := receiver.Receive(ctx, restricted.LocalPeerID(), sgB, destB, ReceiveOptions{Protocol: mode}); !errors.Is(err, grant.ErrUnauthorized) {
			t.Fatalf("mode %d: IssuerB grant on [A]-restricted endpoint err = %v, want grant.ErrUnauthorized", mode, err)
		}
		if _, err := os.Lstat(destB); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mode %d: IssuerB destination published: %v", mode, err)
		}
	}
	if servedB.Load() != 0 || served.Load() != 0 {
		t.Fatalf("restricted endpoint served %d ranges (%d for IssuerB) for an untrusted issuer", served.Load(), servedB.Load())
	}

	resA, err := receiver.Receive(ctx, restricted.LocalPeerID(), sgA, filepath.Join(tmp, "recv", "a.bin"), ReceiveOptions{Protocol: ProtocolAuto})
	if err != nil || resA.SHA256 != shaHex {
		t.Fatalf("IssuerA grant on [A]-restricted endpoint: %+v, %v", resA, err)
	}

	// Replace the sender endpoint with one that has NO allowlist: it must defer
	// to the GrantStore's trusted issuers, which include B.
	if err := restricted.Close(); err != nil {
		t.Fatal(err)
	}
	open, err := NewEndpoint(p.senderPhone, Options{StageDir: stageDir, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = open.Close() })
	if err := open.BindPeer(p.call, recvPub, true); err != nil {
		t.Fatal(err)
	}
	resB, err := receiver.Receive(ctx, open.LocalPeerID(), sgB, filepath.Join(tmp, "recv", "b-open.bin"), ReceiveOptions{Protocol: ProtocolAuto})
	if err != nil || resB.SHA256 != shaHex {
		t.Fatalf("IssuerB grant on store-trusting endpoint: %+v, %v", resB, err)
	}
}
