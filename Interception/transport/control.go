package transport

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	ctlVersion   = 1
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

// writeSubmit sends: [1 byte: msgSubmit][8 bytes BE: request_id]
func writeSubmit(w io.Writer, requestID uint64) error {
	var buf [9]byte
	buf[0] = msgSubmit
	binary.BigEndian.PutUint64(buf[1:], requestID)
	_, err := w.Write(buf[:])
	return err
}

// readSubmit reads a submit message. Returns the request_id.
func readSubmit(r io.Reader) (uint64, error) {
	var buf [9]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	if buf[0] != msgSubmit {
		return 0, fmt.Errorf("expected msgSubmit (%d), got %d", msgSubmit, buf[0])
	}
	return binary.BigEndian.Uint64(buf[1:]), nil
}

// writeControlVerdict sends: [1 byte: msgVerdict][2+N: action][2+N: reason]
func writeControlVerdict(w io.Writer, action, reason string) error {
	if err := writeByte(w, msgVerdict); err != nil {
		return err
	}
	if err := writeStr(w, action); err != nil {
		return err
	}
	return writeStr(w, reason)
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
