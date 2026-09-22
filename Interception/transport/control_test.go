package transport

import (
	"bytes"
	"testing"
)

func TestHelloRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeHello(&buf, "sekret"); err != nil {
		t.Fatal(err)
	}
	v, tok, err := readHello(&buf)
	if err != nil || v != ctlVersion || tok != "sekret" {
		t.Fatalf("hello=(%d,%q,%v)", v, tok, err)
	}
}

func TestAckRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeAck(&buf, ackOK, 3, "/tmp/arena"); err != nil {
		t.Fatal(err)
	}
	st, slot, path, err := readAck(&buf)
	if err != nil || st != ackOK || slot != 3 || path != "/tmp/arena" {
		t.Fatalf("ack=(%d,%d,%q,%v)", st, slot, path, err)
	}
}

func TestSignalRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeSignal(&buf, sigRequest); err != nil {
		t.Fatal(err)
	}
	b, err := readSignal(&buf)
	if err != nil || b != sigRequest {
		t.Fatalf("signal=(%d,%v)", b, err)
	}
}

func TestReadHelloRejectsOversizedToken(t *testing.T) {
	// version(1) + u16 len says 5000 (> maxCtlString) but no bytes follow.
	buf := bytes.NewBuffer([]byte{ctlVersion, 0x13, 0x88})
	if _, _, err := readHello(buf); err == nil {
		t.Fatal("expected error for oversized token length")
	}
}

func TestReadHelloTruncated(t *testing.T) {
	if _, _, err := readHello(bytes.NewBuffer(nil)); err == nil {
		t.Fatal("expected error on empty/truncated hello")
	}
}
