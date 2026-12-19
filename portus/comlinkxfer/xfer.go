package comlinkxfer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/WillBeebe/catena-kit/portus"
	"github.com/WillBeebe/catena-kit/portus/grant"
	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	defaultRPCTimeout = 30 * time.Second
	maxPeerWindow     = 8
	maxPeerServing    = 16
)

// ProtocolMode selects between Comlink CLKD\x02 binary v2 and v1-range fallback.
type ProtocolMode int

const (
	// ProtocolAuto prefers portus/v2-binary (CLKD\x02) and falls back cleanly
	// to portus/v1-range when the binary v2 channel is unavailable or closes
	// mid-transfer, sharing the identical SignedGrant and .portus-<hash>.part.
	ProtocolAuto ProtocolMode = iota
	// ProtocolV2Only requires portus/v2-binary over CLKD\x02 and fails closed if unavailable.
	ProtocolV2Only
	// ProtocolV1Only forces portus/v1-range over encrypted handset range packets.
	ProtocolV1Only
)

// Options configures an Endpoint bound to a caller-owned Comlink handset.Phone.
type Options struct {
	// StageDir is the private content-addressed directory served for inbound
	// range requests. Leave empty on receive-only endpoints.
	StageDir string
	// Store authorizes inbound range requests against persisted SignedGrants
	// and lease-generation watermarks. Required for serving inbound requests.
	Store *grant.GrantStore
	// TrustedIssuers lists Ed25519 issuer public keys trusted to sign grants.
	TrustedIssuers []nex.Public
	// V2ChunkBytes overrides the portus/v2-binary chunk size (default 256 KiB).
	V2ChunkBytes int
	// V1ChunkBytes overrides the portus/v1-range chunk size (default 24 KiB).
	V1ChunkBytes int
	// RPCTimeout bounds each range RPC when caller ctx has no deadline (default 30s).
	RPCTimeout time.Duration
	// Now optionally overrides wall-clock time for grant expiry verification.
	Now func() time.Time
	// OnServeRange is an optional observation hook invoked before sending a
	// range response (used for telemetry and mid-transfer fault injection tests).
	OnServeRange func(protocol string, sg grant.SignedGrant, offset int64, length int)
}

// ReceiveOptions configures one resumable Receive call.
type ReceiveOptions struct {
	Protocol  ProtocolMode
	Transfer  portus.Options
	ChunkSize int
}

// ReceiveResult pairs Portus transfer progress/verification with the Comlink
// wire protocol that completed the transfer.
type ReceiveResult struct {
	portus.Result
	ProtocolUsed   string `json:"protocol_used"`
	FallbackFromV2 bool   `json:"fallback_from_v2,omitempty"`
}

type peerBinding struct {
	call    string
	id      string
	pub     nex.Public
	v2Bound handset.BinaryCall // nil if v1-only or unbound for v2
	tx      chan struct{}
	pending chan struct{}
	serving chan struct{}
}

// waitKey identifies one in-flight RPC by value. Keying on the binding pointer
// would orphan waiters whenever BindPeer replaces the binding for the same call.
type waitKey struct {
	peerID string
	call   string
	proto  byte // 2 = v2-binary, 1 = v1-range
	id     [16]byte
}

type rpcOutcome struct {
	resp rangeRespMsg
	err  error
}

// Endpoint runs bidirectional resumable Portus v2 transfers (portus/v2-binary
// over CLKD\x02 and portus/v1-range fallback) over a caller-owned handset.Phone.
type Endpoint struct {
	phone      *handset.Phone
	stageDir   string
	store      *grant.GrantStore
	issuers    map[string]nex.Public
	v2Chunk    int
	v1Chunk    int
	rpcTimeout time.Duration
	nowFn      func() time.Time
	onServe    func(protocol string, sg grant.SignedGrant, offset int64, length int)

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once

	mu      sync.Mutex
	peers   map[string]*peerBinding
	waiting map[waitKey]chan rpcOutcome
}

// NewEndpoint registers portus/v2-binary and portus/v1-range handlers on phone.
// The caller retains ownership of phone and must call Close before registering
// a replacement endpoint on the same phone.
func NewEndpoint(phone *handset.Phone, opts Options) (*Endpoint, error) {
	if phone == nil {
		return nil, errors.New("portus/comlinkxfer: phone is required")
	}
	var stageDir string
	if opts.StageDir != "" {
		realStage, err := portus.EnsurePrivateDirNoSymlink(opts.StageDir)
		if err != nil {
			return nil, fmt.Errorf("portus/comlinkxfer: prepare stage dir: %w", err)
		}
		stageDir = realStage
	}
	issuers := make(map[string]nex.Public, len(opts.TrustedIssuers))
	for _, pub := range opts.TrustedIssuers {
		if err := pub.Validate(); err != nil {
			return nil, fmt.Errorf("portus/comlinkxfer: invalid trusted issuer: %w", err)
		}
		issuers[pub.ID()] = pub
	}
	v2Chunk := opts.V2ChunkBytes
	if v2Chunk <= 0 {
		v2Chunk = DefaultV2ChunkBytes
	}
	if v2Chunk > MaxV2ChunkBytes {
		return nil, fmt.Errorf("portus/comlinkxfer: v2 chunk size %d exceeds max %d", v2Chunk, MaxV2ChunkBytes)
	}
	v1Chunk := opts.V1ChunkBytes
	if v1Chunk <= 0 {
		v1Chunk = DefaultV1ChunkBytes
	}
	if v1Chunk > MaxV1ChunkBytes {
		return nil, fmt.Errorf("portus/comlinkxfer: v1 chunk size %d exceeds max %d", v1Chunk, MaxV1ChunkBytes)
	}
	rpcTimeout := opts.RPCTimeout
	if rpcTimeout <= 0 {
		rpcTimeout = defaultRPCTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &Endpoint{
		phone:      phone,
		stageDir:   stageDir,
		store:      opts.Store,
		issuers:    issuers,
		v2Chunk:    v2Chunk,
		v1Chunk:    v1Chunk,
		rpcTimeout: rpcTimeout,
		nowFn:      nowFn,
		onServe:    opts.OnServeRange,
		ctx:        ctx,
		cancel:     cancel,
		peers:      make(map[string]*peerBinding),
		waiting:    make(map[waitKey]chan rpcOutcome),
	}
	phone.HandleData(PrefixV2Binary, e.receiveV2)
	phone.HandleData(PrefixV1Range, e.receiveV1)
	return e, nil
}

// LocalPeerID returns the authenticated Nexum public ID of this endpoint's handset.
func (e *Endpoint) LocalPeerID() string {
	if e == nil || e.phone == nil {
		return ""
	}
	return e.phone.Config.Credential.Owner.ID()
}

// BindPeer pins an answered Comlink call to an independently trusted remote
// handset owner key. When enableV2 is true, BindPeer enables and pins Comlink's
// CLKD\x02 binary data channel v2 on call; when false, the peer stays ready for
// portus/v1-range (or binds an already-enabled binary channel if present).
// Rebinding a peer to a new call retires any previous binding cleanly (supporting
// sender restart reconnection).
func (e *Endpoint) BindPeer(call string, peer nex.Public, enableV2 bool) error {
	if e == nil {
		return ErrClosed
	}
	if call == "" || peer.Validate() != nil {
		return circuit.ErrInvalid
	}
	gotPeer, _, err := e.phone.AcceptedPeer(call)
	if err != nil || gotPeer.ID() != peer.ID() || !e.phone.Connected() {
		return circuit.ErrInvalid
	}

	var v2Bound handset.BinaryCall
	if enableV2 {
		v2Bound, err = e.phone.BindBinaryCall(call, peer, true)
		if err != nil {
			return err
		}
	} else if e.phone.BinaryDataChannelEnabled(call) {
		v2Bound, err = e.phone.BindBinaryCall(call, peer, false)
		if err != nil && !errors.Is(err, handset.ErrDataChannelClosed) {
			return err
		}
	}

	id := peer.ID()
	e.mu.Lock()
	if e.ctx.Err() != nil {
		e.mu.Unlock()
		return ErrClosed
	}
	old := e.peers[id]
	var staleCall, staleV2 []chan rpcOutcome
	next := &peerBinding{
		call:    call,
		id:      id,
		pub:     peer,
		v2Bound: v2Bound,
		tx:      make(chan struct{}, 1),
		pending: make(chan struct{}, maxPeerWindow),
		serving: make(chan struct{}, maxPeerServing),
	}
	switch {
	case old != nil && old.call != call:
		// A different call: replies for the old call can never arrive here.
		staleCall = e.failWaitersLocked(old.id, old.call, 0)
	case old != nil:
		// Same call: keep the per-peer send/window/serve semaphores so in-flight
		// work stays bounded and serialized. v1-range waiters survive untouched.
		next.tx, next.pending, next.serving = old.tx, old.pending, old.serving
		// v2 waiters survive only if the binary channel is live before and after.
		if old.v2Bound != nil && (v2Bound == nil || !v2Bound.Ready() || !old.v2Bound.Ready()) {
			staleV2 = e.failWaitersLocked(old.id, old.call, 2)
		}
	}
	e.peers[id] = next
	e.mu.Unlock()

	deliverFailure(staleCall, ErrCallClosed)
	deliverFailure(staleV2, handset.ErrDataChannelClosed)
	return nil
}

func deliverFailure(waiters []chan rpcOutcome, err error) {
	for _, ch := range waiters {
		select {
		case ch <- rpcOutcome{err: err}:
		default:
		}
	}
}

// UnbindPeer removes peerID's binding and fails any pending RPCs for it.
func (e *Endpoint) UnbindPeer(peerID string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	old := e.peers[peerID]
	delete(e.peers, peerID)
	var stale []chan rpcOutcome
	if old != nil {
		stale = e.failWaitersLocked(old.id, old.call, 0)
	}
	e.mu.Unlock()
	deliverFailure(stale, ErrCallClosed)
}

// failWaitersLocked removes and returns waiters for (peerID, call). proto 0
// matches every protocol; otherwise only waiters on that protocol match.
func (e *Endpoint) failWaitersLocked(peerID, call string, proto byte) []chan rpcOutcome {
	var out []chan rpcOutcome
	for k, ch := range e.waiting {
		if k.peerID == peerID && k.call == call && (proto == 0 || k.proto == proto) {
			out = append(out, ch)
			delete(e.waiting, k)
		}
	}
	return out
}

// StageArtifact stores data into this endpoint's private content-addressed
// staging directory and returns its lowercase SHA-256 hex digest and size.
func (e *Endpoint) StageArtifact(data []byte) (string, int64, error) {
	if e == nil {
		return "", 0, ErrClosed
	}
	if e.stageDir == "" {
		return "", 0, errors.New("portus/comlinkxfer: stage directory not configured")
	}
	return stageArtifactFile(e.stageDir, data)
}

// NewTransport constructs a portus.RangeTransport pinned to peerID and sg using
// the selected protocol mode. Returns the transport and the chosen protocol name.
func (e *Endpoint) NewTransport(peerID string, sg grant.SignedGrant, mode ProtocolMode) (portus.RangeTransport, string, error) {
	if e == nil || e.ctx.Err() != nil {
		return nil, "", ErrClosed
	}
	if err := e.verifyGrantLocally(sg); err != nil {
		return nil, "", err
	}
	e.mu.Lock()
	p := e.peers[peerID]
	e.mu.Unlock()
	if p == nil {
		return nil, "", ErrCallClosed
	}
	v2Ready := p.v2Bound != nil && p.v2Bound.Ready()
	switch mode {
	case ProtocolV2Only:
		if !v2Ready {
			return nil, "", ErrV2Unavailable
		}
		return e.transportFor(peerID, sg, 2), CapabilityV2Binary, nil
	case ProtocolV1Only:
		return e.transportFor(peerID, sg, 1), CapabilityV1Range, nil
	case ProtocolAuto:
		if v2Ready {
			return e.transportFor(peerID, sg, 2), CapabilityV2Binary, nil
		}
		return e.transportFor(peerID, sg, 1), CapabilityV1Range, nil
	default:
		return nil, "", fmt.Errorf("portus/comlinkxfer: invalid protocol mode %d", mode)
	}
}

func (e *Endpoint) transportFor(peerID string, sg grant.SignedGrant, proto byte) portus.RangeTransport {
	pinned := sg.Clone()
	return portus.RangeTransportFunc(func(ctx context.Context, req portus.RangeRequest) (portus.RangeResponse, error) {
		if !portus.DigestEqual(req.SHA256, pinned.SHA256) || req.Size != pinned.Size {
			return portus.RangeResponse{}, portus.ErrIntegrity
		}
		return e.fetchRange(ctx, peerID, pinned, proto, req.Offset, req.Length)
	})
}

// Receive verifies sg locally, pulls the artifact resumably into destPath via
// portus.ReceiveRange using portus/v2-binary (CLKD\x02) with seamless fallback
// to portus/v1-range (when opts.Protocol == ProtocolAuto), and inherits Portus
// v1.1 post-link crash recovery and .portus-<hash>.part staging.
func (e *Endpoint) Receive(ctx context.Context, peerID string, sg grant.SignedGrant, destPath string, opts ReceiveOptions) (ReceiveResult, error) {
	if e == nil || e.ctx.Err() != nil {
		return ReceiveResult{}, ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ReceiveResult{}, err
	}
	if err := portus.ValidateDestFilePath(destPath); err != nil {
		return ReceiveResult{}, err
	}
	if err := e.verifyGrantLocally(sg); err != nil {
		return ReceiveResult{}, err
	}

	e.mu.Lock()
	p := e.peers[peerID]
	e.mu.Unlock()
	if p == nil {
		return ReceiveResult{}, ErrCallClosed
	}
	v2Ready := p.v2Bound != nil && p.v2Bound.Ready()
	approved := sg.Approval()

	runV1 := func(transferOpts portus.Options, fallback bool) (ReceiveResult, error) {
		chunk := e.v1Chunk
		if opts.ChunkSize > 0 && opts.ChunkSize < chunk {
			chunk = opts.ChunkSize
		}
		res, err := portus.ReceiveRange(ctx, e.transportFor(peerID, sg, 1), destPath, approved, chunk, transferOpts)
		return ReceiveResult{
			Result:         res,
			ProtocolUsed:   CapabilityV1Range,
			FallbackFromV2: fallback,
		}, err
	}

	switch opts.Protocol {
	case ProtocolV1Only:
		return runV1(opts.Transfer, false)

	case ProtocolV2Only:
		if !v2Ready {
			return ReceiveResult{}, ErrV2Unavailable
		}
		chunk := e.v2Chunk
		if opts.ChunkSize > 0 && opts.ChunkSize < chunk {
			chunk = opts.ChunkSize
		}
		res, err := portus.ReceiveRange(ctx, e.transportFor(peerID, sg, 2), destPath, approved, chunk, opts.Transfer)
		return ReceiveResult{Result: res, ProtocolUsed: CapabilityV2Binary}, err

	case ProtocolAuto:
		if !v2Ready {
			return runV1(opts.Transfer, false)
		}
		chunk := e.v2Chunk
		if opts.ChunkSize > 0 && opts.ChunkSize < chunk {
			chunk = opts.ChunkSize
		}
		resV2, err := portus.ReceiveRange(ctx, e.transportFor(peerID, sg, 2), destPath, approved, chunk, opts.Transfer)
		if err == nil {
			return ReceiveResult{Result: resV2, ProtocolUsed: CapabilityV2Binary}, nil
		}
		if ctx.Err() != nil || !isV2FallbackEligible(err) {
			return ReceiveResult{Result: resV2, ProtocolUsed: CapabilityV2Binary}, err
		}
		// Seamless mid-transfer fallback to portus/v1-range sharing the exact
		// SignedGrant and .portus-<hash>.part already written by v2-binary.
		v1TransferOpts := opts.Transfer
		if v1TransferOpts.MaxBytes > 0 {
			if resV2.WrittenBytes >= v1TransferOpts.MaxBytes {
				return ReceiveResult{Result: resV2, ProtocolUsed: CapabilityV2Binary}, portus.ErrInterrupted
			}
			v1TransferOpts.MaxBytes -= resV2.WrittenBytes
		}
		return runV1(v1TransferOpts, true)

	default:
		return ReceiveResult{}, fmt.Errorf("portus/comlinkxfer: invalid protocol mode %d", opts.Protocol)
	}
}

func isV2FallbackEligible(err error) bool {
	if err == nil {
		return false
	}
	// Never mask authorization, expiry, lease eviction, integrity, or filesystem conflicts.
	if errors.Is(err, grant.ErrLeaseEvicted) ||
		errors.Is(err, grant.ErrExpired) ||
		errors.Is(err, grant.ErrUnauthorized) ||
		errors.Is(err, grant.ErrInvalidSignature) ||
		errors.Is(err, grant.ErrGrantNotFound) ||
		errors.Is(err, grant.ErrInvalidGrant) ||
		errors.Is(err, portus.ErrIntegrity) ||
		errors.Is(err, portus.ErrInterrupted) ||
		errors.Is(err, portus.ErrBusy) ||
		errors.Is(err, os.ErrExist) ||
		errors.Is(err, ErrClosed) {
		return false
	}
	return errors.Is(err, handset.ErrDataChannelClosed) ||
		errors.Is(err, handset.ErrDataChannelAborted) ||
		errors.Is(err, ErrV2Unavailable) ||
		errors.Is(err, context.DeadlineExceeded)
}

func (e *Endpoint) verifyGrantLocally(sg grant.SignedGrant) error {
	now := e.nowFn().UTC()
	localID := e.LocalPeerID()
	if localID == "" || sg.Peer != localID {
		return fmt.Errorf("%w: grant peer does not match local handset identity", grant.ErrUnauthorized)
	}
	if len(e.issuers) == 0 {
		return fmt.Errorf("%w: no trusted grant issuers configured", grant.ErrInvalidSignature)
	}
	pub, ok := e.issuers[sg.IssuerID]
	if !ok {
		return fmt.Errorf("%w: untrusted issuer %q", grant.ErrInvalidSignature, sg.IssuerID)
	}
	return grant.Verify(sg, pub, now)
}

func (e *Endpoint) fetchRange(ctx context.Context, peerID string, sg grant.SignedGrant, proto byte, offset int64, length int) (portus.RangeResponse, error) {
	if e.ctx.Err() != nil {
		return portus.RangeResponse{}, ErrClosed
	}
	e.mu.Lock()
	p := e.peers[peerID]
	e.mu.Unlock()
	if p == nil {
		return portus.RangeResponse{}, ErrCallClosed
	}
	if proto == 2 && (p.v2Bound == nil || !p.v2Bound.Ready()) {
		return portus.RangeResponse{}, handset.ErrDataChannelClosed
	}

	rpcCtx, cancel := context.WithTimeout(ctx, e.rpcTimeout)
	defer cancel()

	select {
	case <-rpcCtx.Done():
		return portus.RangeResponse{}, rpcCtx.Err()
	case <-e.ctx.Done():
		return portus.RangeResponse{}, ErrClosed
	case p.pending <- struct{}{}:
		defer func() { <-p.pending }()
	}

	var reqID [16]byte
	if _, err := rand.Read(reqID[:]); err != nil {
		return portus.RangeResponse{}, err
	}
	req := rangeReqMsg{
		ReqID:  reqID,
		Grant:  sg,
		Offset: offset,
		Length: length,
	}
	var wire []byte
	var err error
	if proto == 2 {
		wire, err = encodeV2Req(req)
	} else {
		wire, err = encodeV1Req(req)
	}
	if err != nil {
		return portus.RangeResponse{}, err
	}
	defer clear(wire)

	key := waitKey{peerID: p.id, call: p.call, proto: proto, id: reqID}
	done := make(chan rpcOutcome, 1)
	e.mu.Lock()
	if e.ctx.Err() != nil {
		e.mu.Unlock()
		return portus.RangeResponse{}, ErrClosed
	}
	e.waiting[key] = done
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.waiting, key)
		e.mu.Unlock()
	}()

	sendCtx, cancelSend := context.WithCancel(rpcCtx)
	stopAfter := context.AfterFunc(e.ctx, cancelSend)
	sendErr := e.sendWire(sendCtx, p, proto, wire)
	stopAfter()
	cancelSend()
	if sendErr != nil {
		if e.ctx.Err() != nil && rpcCtx.Err() == nil {
			return portus.RangeResponse{}, ErrClosed
		}
		return portus.RangeResponse{}, sendErr
	}

	select {
	case out := <-done:
		if out.err != nil {
			return portus.RangeResponse{}, out.err
		}
		if out.resp.ErrCode != 0 {
			return portus.RangeResponse{}, mapWireErrToClient(out.resp.ErrCode, out.resp.ErrMsg)
		}
		return portus.RangeResponse{
			Data:      out.resp.Data,
			EOF:       out.resp.EOF,
			TotalSize: out.resp.TotalSize,
		}, nil
	case <-rpcCtx.Done():
		return portus.RangeResponse{}, rpcCtx.Err()
	case <-e.ctx.Done():
		return portus.RangeResponse{}, ErrClosed
	}
}

// sendWire serializes outbound wire frames per peer so concurrent multi-frame
// transfers stay within reassembler budgets. Never hold p.tx while awaiting a reply.
func (e *Endpoint) sendWire(ctx context.Context, p *peerBinding, proto byte, wire []byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-e.ctx.Done():
		return ErrClosed
	case p.tx <- struct{}{}:
		defer func() { <-p.tx }()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if proto == 2 {
		if p.v2Bound == nil || !p.v2Bound.Ready() {
			return handset.ErrDataChannelClosed
		}
		_, err := p.v2Bound.SendData(ctx, wire)
		return err
	}
	if !e.phone.Connected() {
		return ErrCallClosed
	}
	_, err := e.phone.ActSubmission(ctx, p.call, "say", string(wire))
	return err
}

func (e *Endpoint) receiveV2(call string, sender nex.Public, wire []byte) (string, error) {
	return e.receiveFrame(2, call, sender, wire)
}

func (e *Endpoint) receiveV1(call string, sender nex.Public, wire []byte) (string, error) {
	return e.receiveFrame(1, call, sender, wire)
}

func (e *Endpoint) receiveFrame(proto byte, call string, sender nex.Public, wire []byte) (string, error) {
	var kind byte
	var req *rangeReqMsg
	var resp *rangeRespMsg
	var err error
	if proto == 2 {
		kind, req, resp, err = decodeV2(wire)
	} else {
		kind, req, resp, err = decodeV1(wire)
	}
	if err != nil {
		return "", handset.ErrInvalidDataFrame
	}

	e.mu.Lock()
	p := e.peers[sender.ID()]
	e.mu.Unlock()
	if e.ctx.Err() != nil || p == nil || p.call != call {
		return "", circuit.ErrInvalid
	}
	if proto == 2 && (p.v2Bound == nil || !p.v2Bound.Ready()) {
		return "", handset.ErrDataChannelClosed
	}

	switch kind {
	case msgKindReq:
		// Never perform disk I/O or submit replies on the handset read loop.
		reqCopy := *req
		reqCopy.Grant = req.Grant.Clone()
		select {
		case p.serving <- struct{}{}:
			go e.serveRequest(p, proto, reqCopy)
		default:
			return "", handset.ErrDataTooManyTransfers
		}
		return "", nil

	case msgKindRespOK, msgKindRespEr:
		key := waitKey{peerID: p.id, call: p.call, proto: proto, id: resp.ReqID}
		e.mu.Lock()
		ch := e.waiting[key]
		delete(e.waiting, key)
		e.mu.Unlock()
		if ch != nil {
			ch <- rpcOutcome{resp: *resp}
		}
		return "", nil

	default:
		return "", handset.ErrInvalidDataFrame
	}
}

func (e *Endpoint) serveRequest(p *peerBinding, proto byte, req rangeReqMsg) {
	defer func() { <-p.serving }()
	if e.ctx.Err() != nil {
		return
	}
	protoName := CapabilityV1Range
	maxChunk := MaxV1ChunkBytes
	if proto == 2 {
		protoName = CapabilityV2Binary
		maxChunk = MaxV2ChunkBytes
	}

	sendErrReply := func(err error) {
		code, msg := mapServerErrToWire(err)
		var wire []byte
		if proto == 2 {
			wire = encodeV2RespErr(req.ReqID, code, msg)
		} else {
			var encErr error
			wire, encErr = encodeV1RespErr(req.ReqID, code, msg)
			if encErr != nil {
				return
			}
		}
		defer clear(wire)
		ctx, cancel := context.WithTimeout(e.ctx, e.rpcTimeout)
		defer cancel()
		_ = e.sendWire(ctx, p, proto, wire)
	}

	if e.store == nil || e.stageDir == "" {
		sendErrReply(grant.ErrUnauthorized)
		return
	}
	if req.Offset < 0 || req.Length <= 0 || req.Length > maxChunk {
		sendErrReply(ErrBadFrame)
		return
	}

	now := e.nowFn().UTC()
	var authorized grant.SignedGrant
	var authErr error
	if len(e.issuers) > 0 {
		// An explicit endpoint allowlist is authoritative. Never widen it to
		// issuers the (possibly shared) GrantStore happens to trust.
		pub, ok := e.issuers[req.Grant.IssuerID]
		if !ok {
			sendErrReply(fmt.Errorf("%w: issuer not trusted by this endpoint", grant.ErrInvalidSignature))
			return
		}
		authorized, authErr = e.store.Authorize(req.Grant, p.id, pub, now)
	} else {
		authorized, authErr = e.store.AuthorizeTrusted(req.Grant, p.id, now)
	}
	if authErr != nil {
		sendErrReply(authErr)
		return
	}

	if e.onServe != nil {
		e.onServe(protoName, authorized.Clone(), req.Offset, req.Length)
	}

	data, eof, totalSize, err := readStagedRange(e.stageDir, authorized.SHA256, authorized.Size, req.Offset, req.Length)
	if err != nil {
		sendErrReply(err)
		return
	}

	resp := rangeRespMsg{
		ReqID:     req.ReqID,
		Data:      data,
		EOF:       eof,
		TotalSize: totalSize,
	}
	var wire []byte
	if proto == 2 {
		wire, err = encodeV2RespOK(resp)
	} else {
		wire, err = encodeV1RespOK(resp)
	}
	if err != nil {
		sendErrReply(err)
		return
	}
	defer clear(wire)
	ctx, cancel := context.WithTimeout(e.ctx, e.rpcTimeout)
	defer cancel()
	_ = e.sendWire(ctx, p, proto, wire)
}

// Close unregisters Portus data handlers from the caller-owned phone and wakes
// all pending transfer RPCs. It does not close the phone itself.
func (e *Endpoint) Close() error {
	if e == nil {
		return nil
	}
	e.closeOnce.Do(func() {
		e.cancel()
		if e.phone != nil {
			e.phone.HandleData(PrefixV2Binary, nil)
			e.phone.HandleData(PrefixV1Range, nil)
		}
		e.mu.Lock()
		var waiters []chan rpcOutcome
		for k, ch := range e.waiting {
			waiters = append(waiters, ch)
			delete(e.waiting, k)
		}
		e.mu.Unlock()
		for _, ch := range waiters {
			select {
			case ch <- rpcOutcome{err: ErrClosed}:
			default:
			}
		}
	})
	return nil
}
