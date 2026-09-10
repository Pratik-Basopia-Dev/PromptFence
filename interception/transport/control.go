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
