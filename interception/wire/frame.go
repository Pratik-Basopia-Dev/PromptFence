// Package wire is the S0<->S1 wire protocol: a lean, length-prefixed binary
// framing plus a hand-rolled codec for model.InterceptRequest and model.Verdict.
//
// Design goals, in order: security, low footprint, low latency.
//   - Security: decoding does no reflection and never trusts a length field. Every
//     read is bounded against the bytes actually present, so a hostile or buggy
//     peer cannot make the decoder allocate or loop out of proportion to the input.
//   - Footprint: zero third-party dependencies; the request body is decoded as a
//     sub-slice of the frame buffer (no extra copy).
//   - Latency: fixed 8-byte header, single ReadFull for the payload.
//
// Wire format of one frame:
//
//	 0      2      3      4                8                8+len
//	+------+------+------+----------------+-----------------+
//	|magic |ver   |type  | payload length | payload ...     |
//	|"PF"  |0x01  |1..5  | uint32 BE       |                 |
//	+------+------+------+----------------+-----------------+
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Frame header layout.
const (
	headerSize = 8
	version    = 0x01
)

// ProtocolVersion is the wire version this build speaks, exported so the server
// can reject mismatched clients.
const ProtocolVersion uint64 = version

var magic = [2]byte{'P', 'F'}

// Message types.
const (
	MsgHello    byte = 1 // client -> server: {version, token}
	MsgHelloAck byte = 2 // server -> client: {status}
	MsgRequest  byte = 3 // client -> server: InterceptRequest
	MsgResponse byte = 4 // server -> client: Verdict
	MsgError    byte = 5 // server -> client: {message} (a short reason string; no request content)
)

// HelloAck status codes.
const (
	AckOK              byte = 0
	AckUnauthorized    byte = 1
	AckVersionMismatch byte = 2
)

// Errors. These are sentinel values so callers can branch (e.g. auth failures
// must not be retried).
var (
	ErrBadMagic      = errors.New("wire: bad frame magic")
	ErrBadVersion    = errors.New("wire: unsupported protocol version")
	ErrFrameTooLarge = errors.New("wire: frame exceeds max size")
	ErrTruncated     = errors.New("wire: truncated payload")
	ErrUnauthorized  = errors.New("wire: unauthorized")
)

// WriteFrame writes one frame. It refuses payloads larger than maxFrame (and
// larger than a uint32 can express) so a caller cannot emit a frame its peer
// would reject mid-stream.
func WriteFrame(w io.Writer, typ byte, payload []byte, maxFrame int64) error {
	n := int64(len(payload))
	if n > maxFrame {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, maxFrame)
	}
	if n > math.MaxUint32 {
		return fmt.Errorf("%w: %d exceeds uint32", ErrFrameTooLarge, n)
	}
	var hdr [headerSize]byte
	hdr[0], hdr[1] = magic[0], magic[1]
	hdr[2] = version
	hdr[3] = typ
	binary.BigEndian.PutUint32(hdr[4:], uint32(n))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads one frame, validating magic, version, and — critically — that
// the declared payload length does not exceed maxFrame before allocating for it.
//
// Invariant: the returned payload is a freshly allocated buffer that callers may
// alias (the codec returns InterceptRequest.Body as a sub-slice of it). Do not
// introduce a buffer pool here without revisiting those aliasing call sites.
func ReadFrame(r io.Reader, maxFrame int64) (typ byte, payload []byte, err error) {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err // io.EOF / io.ErrUnexpectedEOF propagate as-is
	}
	if hdr[0] != magic[0] || hdr[1] != magic[1] {
		return 0, nil, ErrBadMagic
	}
	if hdr[2] != version {
		return 0, nil, fmt.Errorf("%w: %d", ErrBadVersion, hdr[2])
	}
	typ = hdr[3]
	n := int64(binary.BigEndian.Uint32(hdr[4:]))
	if n > maxFrame {
		return 0, nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, maxFrame)
	}
	if n == 0 {
		return typ, nil, nil
	}
	buf := make([]byte, n) // n is bounded by maxFrame, checked above
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrTruncated, err)
	}
	return typ, buf, nil
}
