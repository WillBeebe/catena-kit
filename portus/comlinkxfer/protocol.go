// Package comlinkxfer implements resumable Portus v2 artifact transfers over
// authenticated, end-to-end encrypted Comlink handset calls.
//
// Two wire protocols share identical Ed25519 SignedGrants (portus/grant) and
// identical local .portus-<hash>.part staging files (portus):
//
//   - portus/v2-binary: zero-base64 binary framing over Comlink's CLKD\x02
//     binary data channel (handset.BinaryCall / handset.CapabilityDataChannelV2)
//     with receiver-driven credit flow control.
//   - portus/v1-range: bounded JSON range framing over encrypted handset "say"
//     packets intercepted via HandleData, providing seamless fallback and
//     mid-transfer resume when binary v2 is unavailable or disabled.
//
// No SSH transport is supported or included.
package comlinkxfer

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/WillBeebe/catena-kit/portus"
	"github.com/WillBeebe/catena-kit/portus/grant"
	"github.com/WillBeebe/nexum/v3/circuit"
)

const (
	// CapabilityV2Binary advertises binary range transfers over Comlink CLKD\x02.
	CapabilityV2Binary = "portus/v2-binary"
	// CapabilityV1Range advertises JSON range fallback transfers.
	CapabilityV1Range = "portus/v1-range"

	// PrefixV2Binary routes binary v2 frames through handset.Phone.HandleData.
	PrefixV2Binary = "portus/v2-binary\n"
	// PrefixV1Range routes JSON v1 fallback frames through handset.Phone.HandleData.
	PrefixV1Range = "portus/v1-range\n"

	// DefaultV2ChunkBytes matches Portus's 256 KiB staging block over CLKD\x02.
	DefaultV2ChunkBytes = portus.MaxChunkBytes
	// MaxV2ChunkBytes is the maximum raw chunk payload in a portus/v2-binary response.
	MaxV2ChunkBytes = portus.MaxChunkBytes

	// DefaultV1ChunkBytes matches the 24 KiB base64-safe chunk size for v1-range.
	DefaultV1ChunkBytes = portus.DefaultChunkBytes
	// MaxV1ChunkBytes caps v1-range chunks so JSON+base64 stays strictly under circuit.MaxText.
	MaxV1ChunkBytes = portus.DefaultChunkBytes

	maxGrantWireBytes = 16 << 10
	maxWireErrBytes   = 1024
)

const (
	msgKindReq    byte = 1
	msgKindRespOK byte = 2
	msgKindRespEr byte = 3
)

type wireErrCode byte

const (
	errCodeInternal     wireErrCode = 1
	errCodeBadRequest   wireErrCode = 2
	errCodeUnauthorized wireErrCode = 3
	errCodeExpired      wireErrCode = 4
	errCodeLeaseEvicted wireErrCode = 5
	errCodeUnavailable  wireErrCode = 6
)

const (
	v2CommonHeaderLen = len(PrefixV2Binary) + 1 + 16 // prefix + kind + reqID
	v2ReqFixedLen     = v2CommonHeaderLen + 4 + 8 + 4
	v2RespOKFixedLen  = v2CommonHeaderLen + 1 + 8 + 4
	v2RespErrFixedLen = v2CommonHeaderLen + 1 + 2
	maxV2MessageBytes = v2RespOKFixedLen + MaxV2ChunkBytes
)

var (
	ErrClosed        = errors.New("portus/comlinkxfer: endpoint closed")
	ErrCallClosed    = errors.New("portus/comlinkxfer: peer call closed or unbound")
	ErrV2Unavailable = errors.New("portus/comlinkxfer: portus/v2-binary channel unavailable")
	ErrBadFrame      = errors.New("portus/comlinkxfer: malformed transfer frame")
)

type rangeReqMsg struct {
	ReqID  [16]byte
	Grant  grant.SignedGrant
	Offset int64
	Length int
}

type rangeRespMsg struct {
	ReqID     [16]byte
	Data      []byte
	EOF       bool
	TotalSize int64
	ErrCode   wireErrCode
	ErrMsg    string
}

func encodeV2Req(req rangeReqMsg) ([]byte, error) {
	if req.Offset < 0 || req.Length <= 0 || req.Length > MaxV2ChunkBytes {
		return nil, ErrBadFrame
	}
	grantJSON, err := json.Marshal(req.Grant)
	if err != nil || len(grantJSON) == 0 || len(grantJSON) > maxGrantWireBytes {
		return nil, ErrBadFrame
	}
	wire := make([]byte, v2ReqFixedLen+len(grantJSON))
	copy(wire, PrefixV2Binary)
	pos := len(PrefixV2Binary)
	wire[pos] = msgKindReq
	pos++
	copy(wire[pos:pos+16], req.ReqID[:])
	pos += 16
	binary.BigEndian.PutUint32(wire[pos:pos+4], uint32(len(grantJSON)))
	pos += 4
	copy(wire[pos:pos+len(grantJSON)], grantJSON)
	pos += len(grantJSON)
	binary.BigEndian.PutUint64(wire[pos:pos+8], uint64(req.Offset))
	pos += 8
	binary.BigEndian.PutUint32(wire[pos:pos+4], uint32(req.Length))
	return wire, nil
}

func encodeV2RespOK(resp rangeRespMsg) ([]byte, error) {
	if resp.TotalSize < 0 || len(resp.Data) > MaxV2ChunkBytes {
		return nil, ErrBadFrame
	}
	wire := make([]byte, v2RespOKFixedLen+len(resp.Data))
	copy(wire, PrefixV2Binary)
	pos := len(PrefixV2Binary)
	wire[pos] = msgKindRespOK
	pos++
	copy(wire[pos:pos+16], resp.ReqID[:])
	pos += 16
	if resp.EOF {
		wire[pos] = 1
	}
	pos++
	binary.BigEndian.PutUint64(wire[pos:pos+8], uint64(resp.TotalSize))
	pos += 8
	binary.BigEndian.PutUint32(wire[pos:pos+4], uint32(len(resp.Data)))
	pos += 4
	copy(wire[pos:], resp.Data)
	return wire, nil
}

func encodeV2RespErr(reqID [16]byte, code wireErrCode, msg string) []byte {
	msg = sanitizeWireErr(msg)
	wire := make([]byte, v2RespErrFixedLen+len(msg))
	copy(wire, PrefixV2Binary)
	pos := len(PrefixV2Binary)
	wire[pos] = msgKindRespEr
	pos++
	copy(wire[pos:pos+16], reqID[:])
	pos += 16
	wire[pos] = byte(code)
	pos++
	binary.BigEndian.PutUint16(wire[pos:pos+2], uint16(len(msg)))
	pos += 2
	copy(wire[pos:], msg)
	return wire
}

func decodeV2(wire []byte) (kind byte, req *rangeReqMsg, resp *rangeRespMsg, err error) {
	if len(wire) < v2CommonHeaderLen || len(wire) > maxV2MessageBytes || !bytes.HasPrefix(wire, []byte(PrefixV2Binary)) {
		return 0, nil, nil, ErrBadFrame
	}
	pos := len(PrefixV2Binary)
	kind = wire[pos]
	pos++
	var reqID [16]byte
	copy(reqID[:], wire[pos:pos+16])
	pos += 16

	switch kind {
	case msgKindReq:
		if len(wire) < v2ReqFixedLen {
			return 0, nil, nil, ErrBadFrame
		}
		grantLen := int(binary.BigEndian.Uint32(wire[pos : pos+4]))
		pos += 4
		if grantLen == 0 || grantLen > maxGrantWireBytes || len(wire) != v2ReqFixedLen+grantLen {
			return 0, nil, nil, ErrBadFrame
		}
		var sg grant.SignedGrant
		if err := json.Unmarshal(wire[pos:pos+grantLen], &sg); err != nil {
			return 0, nil, nil, ErrBadFrame
		}
		pos += grantLen
		offU := binary.BigEndian.Uint64(wire[pos : pos+8])
		pos += 8
		length := int(binary.BigEndian.Uint32(wire[pos : pos+4]))
		if offU > (1<<63-1) || length <= 0 || length > MaxV2ChunkBytes {
			return 0, nil, nil, ErrBadFrame
		}
		return kind, &rangeReqMsg{
			ReqID:  reqID,
			Grant:  sg,
			Offset: int64(offU),
			Length: length,
		}, nil, nil

	case msgKindRespOK:
		if len(wire) < v2RespOKFixedLen {
			return 0, nil, nil, ErrBadFrame
		}
		flags := wire[pos]
		if flags&^byte(1) != 0 {
			return 0, nil, nil, ErrBadFrame
		}
		pos++
		totalU := binary.BigEndian.Uint64(wire[pos : pos+8])
		pos += 8
		dataLen := int(binary.BigEndian.Uint32(wire[pos : pos+4]))
		pos += 4
		if totalU > (1<<63-1) || dataLen > MaxV2ChunkBytes || len(wire) != v2RespOKFixedLen+dataLen {
			return 0, nil, nil, ErrBadFrame
		}
		return kind, nil, &rangeRespMsg{
			ReqID:     reqID,
			EOF:       flags&1 != 0,
			TotalSize: int64(totalU),
			Data:      bytes.Clone(wire[pos:]),
		}, nil

	case msgKindRespEr:
		if len(wire) < v2RespErrFixedLen {
			return 0, nil, nil, ErrBadFrame
		}
		code := wireErrCode(wire[pos])
		pos++
		msgLen := int(binary.BigEndian.Uint16(wire[pos : pos+2]))
		pos += 2
		if code == 0 || msgLen > maxWireErrBytes || len(wire) != v2RespErrFixedLen+msgLen {
			return 0, nil, nil, ErrBadFrame
		}
		return kind, nil, &rangeRespMsg{
			ReqID:   reqID,
			ErrCode: code,
			ErrMsg:  sanitizeWireErr(string(wire[pos:])),
		}, nil

	default:
		return 0, nil, nil, ErrBadFrame
	}
}

type v1Envelope struct {
	Kind      byte               `json:"k"`
	ReqID     string             `json:"id"`
	Grant     *grant.SignedGrant `json:"grant,omitempty"`
	Offset    int64              `json:"offset,omitempty"`
	Length    int                `json:"length,omitempty"`
	Data      []byte             `json:"data,omitempty"`
	EOF       bool               `json:"eof,omitempty"`
	TotalSize int64              `json:"total_size,omitempty"`
	ErrCode   wireErrCode        `json:"err_code,omitempty"`
	ErrMsg    string             `json:"err,omitempty"`
}

func encodeV1Req(req rangeReqMsg) ([]byte, error) {
	if req.Offset < 0 || req.Length <= 0 || req.Length > MaxV1ChunkBytes {
		return nil, ErrBadFrame
	}
	sg := req.Grant.Clone()
	env := v1Envelope{
		Kind:   msgKindReq,
		ReqID:  hex.EncodeToString(req.ReqID[:]),
		Grant:  &sg,
		Offset: req.Offset,
		Length: req.Length,
	}
	return marshalV1(env)
}

func encodeV1RespOK(resp rangeRespMsg) ([]byte, error) {
	if resp.TotalSize < 0 || len(resp.Data) > MaxV1ChunkBytes {
		return nil, ErrBadFrame
	}
	env := v1Envelope{
		Kind:      msgKindRespOK,
		ReqID:     hex.EncodeToString(resp.ReqID[:]),
		Data:      resp.Data,
		EOF:       resp.EOF,
		TotalSize: resp.TotalSize,
	}
	return marshalV1(env)
}

func encodeV1RespErr(reqID [16]byte, code wireErrCode, msg string) ([]byte, error) {
	env := v1Envelope{
		Kind:    msgKindRespEr,
		ReqID:   hex.EncodeToString(reqID[:]),
		ErrCode: code,
		ErrMsg:  sanitizeWireErr(msg),
	}
	return marshalV1(env)
}

func marshalV1(env v1Envelope) ([]byte, error) {
	body, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	wire := make([]byte, len(PrefixV1Range)+len(body))
	copy(wire, PrefixV1Range)
	copy(wire[len(PrefixV1Range):], body)
	if len(wire) > circuit.MaxText {
		return nil, ErrBadFrame
	}
	return wire, nil
}

func decodeV1(wire []byte) (kind byte, req *rangeReqMsg, resp *rangeRespMsg, err error) {
	if len(wire) <= len(PrefixV1Range) || len(wire) > circuit.MaxText || !bytes.HasPrefix(wire, []byte(PrefixV1Range)) {
		return 0, nil, nil, ErrBadFrame
	}
	var env v1Envelope
	if err := json.Unmarshal(wire[len(PrefixV1Range):], &env); err != nil {
		return 0, nil, nil, ErrBadFrame
	}
	var reqID [16]byte
	rawID, decErr := hex.DecodeString(env.ReqID)
	if decErr != nil || len(rawID) != len(reqID) {
		return 0, nil, nil, ErrBadFrame
	}
	copy(reqID[:], rawID)
	switch env.Kind {
	case msgKindReq:
		if env.Grant == nil || env.Offset < 0 || env.Length <= 0 || env.Length > MaxV1ChunkBytes {
			return 0, nil, nil, ErrBadFrame
		}
		return env.Kind, &rangeReqMsg{
			ReqID:  reqID,
			Grant:  env.Grant.Clone(),
			Offset: env.Offset,
			Length: env.Length,
		}, nil, nil
	case msgKindRespOK:
		if env.TotalSize < 0 || len(env.Data) > MaxV1ChunkBytes {
			return 0, nil, nil, ErrBadFrame
		}
		return env.Kind, nil, &rangeRespMsg{
			ReqID:     reqID,
			Data:      bytes.Clone(env.Data),
			EOF:       env.EOF,
			TotalSize: env.TotalSize,
		}, nil
	case msgKindRespEr:
		if env.ErrCode == 0 {
			return 0, nil, nil, ErrBadFrame
		}
		return env.Kind, nil, &rangeRespMsg{
			ReqID:   reqID,
			ErrCode: env.ErrCode,
			ErrMsg:  sanitizeWireErr(env.ErrMsg),
		}, nil
	default:
		return 0, nil, nil, ErrBadFrame
	}
}

func sanitizeWireErr(s string) string {
	if len(s) == 0 {
		return ""
	}
	out := make([]byte, 0, min(len(s), maxWireErrBytes))
	for _, r := range s {
		if r < 32 || r == 127 || r == utf8.RuneError {
			continue
		}
		var tmp [utf8.UTFMax]byte
		n := utf8.EncodeRune(tmp[:], r)
		if len(out)+n > maxWireErrBytes {
			break
		}
		out = append(out, tmp[:n]...)
	}
	return string(out)
}

func mapServerErrToWire(err error) (wireErrCode, string) {
	switch {
	case errors.Is(err, grant.ErrLeaseEvicted):
		return errCodeLeaseEvicted, "lease generation or fence evicted"
	case errors.Is(err, grant.ErrExpired):
		return errCodeExpired, "grant expired"
	case errors.Is(err, grant.ErrInvalidSignature), errors.Is(err, grant.ErrUnauthorized), errors.Is(err, grant.ErrGrantNotFound):
		return errCodeUnauthorized, "unauthorized grant"
	case errors.Is(err, grant.ErrInvalidGrant), errors.Is(err, ErrBadFrame):
		return errCodeBadRequest, "invalid range request"
	default:
		return errCodeUnavailable, "artifact range unavailable"
	}
}

func mapWireErrToClient(code wireErrCode, msg string) error {
	switch code {
	case errCodeLeaseEvicted:
		return fmt.Errorf("%w: %s", grant.ErrLeaseEvicted, msg)
	case errCodeExpired:
		return fmt.Errorf("%w: %s", grant.ErrExpired, msg)
	case errCodeUnauthorized:
		return fmt.Errorf("%w: %s", grant.ErrUnauthorized, msg)
	case errCodeBadRequest:
		return fmt.Errorf("%w: %s", ErrBadFrame, msg)
	default:
		if msg == "" {
			return errors.New("portus/comlinkxfer: remote artifact unavailable")
		}
		return fmt.Errorf("portus/comlinkxfer: remote error: %s", msg)
	}
}
