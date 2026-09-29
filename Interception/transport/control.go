package transport

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// ctlVersion 2 changed submit from a single request ID to a batch, so one
	// intercept carrying N attachments maps to N pf_data entries. Bumped rather
	// than reused: a v1 peer must fail the handshake loudly instead of
	// misparsing the count word as the high bytes of an ID.
	ctlVersion   = 2
	maxCtlString = 4096

	ackOK              byte = 0
	ackUnauthorized    byte = 1
	ackVersionMismatch byte = 2

	sigRequest byte = 1
	sigOK      byte = 0
	sigErr     byte = 1
)

func writeStr(w io.Writer, s string) error {
	if len(s) > maxCtlString {
		return fmt.Errorf("control: string too long (%d)", len(s))
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(s)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := io.WriteString(w, s)
	return err
}

func readStr(r io.Reader) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > maxCtlString {
		return "", fmt.Errorf("control: string length %d exceeds max", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

func writeHello(w io.Writer, token string) error {
	if _, err := w.Write([]byte{ctlVersion}); err != nil {
		return err
	}
	return writeStr(w, token)
}

func readHello(r io.Reader) (int, string, error) {
	var v [1]byte
	if _, err := io.ReadFull(r, v[:]); err != nil {
		return 0, "", err
	}
	tok, err := readStr(r)
	if err != nil {
		return 0, "", err
	}
	return int(v[0]), tok, nil
}

func writeAck(w io.Writer, status byte, slot int, arenaPath string) error {
	var hdr [5]byte
	hdr[0] = status
	binary.BigEndian.PutUint32(hdr[1:], uint32(slot))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	return writeStr(w, arenaPath)
}

func readAck(r io.Reader) (byte, int, string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, "", err
	}
	path, err := readStr(r)
	if err != nil {
		return 0, 0, "", err
	}
	return hdr[0], int(binary.BigEndian.Uint32(hdr[1:])), path, nil
}

func writeSignal(w io.Writer, b byte) error {
	_, err := w.Write([]byte{b})
	return err
}

func readSignal(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// --- new control messages for the pf_data architecture -----------------------
// The UDS now carries only metadata, never payload bytes.

const (
	msgSubmit  byte = 2
	msgVerdict byte = 3
)

func writeByte(w io.Writer, b byte) error {
	_, err := w.Write([]byte{b})
	return err
}

func readByte(r io.Reader) (byte, error) {
	var buf [1]byte
	_, err := io.ReadFull(r, buf[:])
	return buf[0], err
}

// maxSubmitBatch bounds the request IDs one submit may carry. It matches
// normalize's per-request attachment ceiling, so the wire never rejects a body
// normalize accepted.
const maxSubmitBatch = 1024

// writeSubmit sends one batch:
//
//	[1 byte: msgSubmit][2 bytes BE: count][count x 8 bytes BE: request_id]
//
// Every ID belongs to the same intercept: S0 wrote one pf_data entry per
// attachment, and S1 must wait for all of them before answering once.
func writeSubmit(w io.Writer, requestIDs []uint64) error {
	if len(requestIDs) == 0 {
		return fmt.Errorf("control: submit needs at least one request id")
	}
	if len(requestIDs) > maxSubmitBatch {
		return fmt.Errorf("control: submit batch %d exceeds max %d",
			len(requestIDs), maxSubmitBatch)
	}
	buf := make([]byte, 3+8*len(requestIDs))
	buf[0] = msgSubmit
	binary.BigEndian.PutUint16(buf[1:], uint16(len(requestIDs)))
	for i, id := range requestIDs {
		binary.BigEndian.PutUint64(buf[3+8*i:], id)
	}
	_, err := w.Write(buf)
	return err
}

// readSubmit reads a submit batch and returns its request IDs.
func readSubmit(r io.Reader) ([]uint64, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != msgSubmit {
		return nil, fmt.Errorf("expected msgSubmit (%d), got %d", msgSubmit, hdr[0])
	}
	n := int(binary.BigEndian.Uint16(hdr[1:]))
	if n == 0 {
		return nil, fmt.Errorf("control: submit batch is empty")
	}
	if n > maxSubmitBatch {
		return nil, fmt.Errorf("control: submit batch %d exceeds max %d", n, maxSubmitBatch)
	}
	raw := make([]byte, 8*n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	ids := make([]uint64, n)
	for i := range ids {
		ids[i] = binary.BigEndian.Uint64(raw[8*i:])
	}
	return ids, nil
}

// writeControlVerdict sends: [1 byte: msgVerdict][2+N: action][2+N: reason]
//
// Marshalled into one buffer and written once, the way writeSubmit does: the
// message fits in a single 64-byte frame, and the tag/length/string-per-field
// shape cost five write(2) on a socket with no buffering, which the peer answered
// with five read(2). That is scheduler latency on the verdict path, per request,
// for bytes that always travel together. The wire layout is unchanged.
func writeControlVerdict(w io.Writer, action, reason string) error {
	if len(action) > maxCtlString {
		return fmt.Errorf("control: string too long (%d)", len(action))
	}
	if len(reason) > maxCtlString {
		return fmt.Errorf("control: string too long (%d)", len(reason))
	}
	buf := make([]byte, 0, 5+len(action)+len(reason))
	buf = append(buf, msgVerdict)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(action)))
	buf = append(buf, action...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(reason)))
	buf = append(buf, reason...)
	_, err := w.Write(buf)
	return err
}

// readControlVerdict reads a verdict message.
func readControlVerdict(r io.Reader) (action, reason string, err error) {
	b, err := readByte(r)
	if err != nil {
		return "", "", err
	}
	if b != msgVerdict {
		return "", "", fmt.Errorf("expected msgVerdict (%d), got %d", msgVerdict, b)
	}
	action, err = readStr(r)
	if err != nil {
		return "", "", err
	}
	reason, err = readStr(r)
	return action, reason, err
}
