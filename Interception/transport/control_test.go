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

// countingWriter records how many Write calls a marshaller makes. On a UDS every
// call is a syscall the peer answers with a read, so the count is the cost.
type countingWriter struct {
	buf    bytes.Buffer
	writes int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.writes++
	return c.buf.Write(p)
}

// TestWriteControlVerdictSingleWrite pins M4: the verdict is one syscall, not one
// per field. It also pins the wire layout byte-for-byte, because the whole point
// of buffering is that the peer cannot tell the difference.
func TestWriteControlVerdictSingleWrite(t *testing.T) {
	var w countingWriter
	if err := writeControlVerdict(&w, "redact", "pii"); err != nil {
		t.Fatalf("writeControlVerdict: %v", err)
	}
	if w.writes != 1 {
		t.Fatalf("writeControlVerdict made %d Write calls, want 1", w.writes)
	}
	want := []byte{msgVerdict, 0, 6, 'r', 'e', 'd', 'a', 'c', 't', 0, 3, 'p', 'i', 'i'}
	if got := w.buf.Bytes(); !bytes.Equal(got, want) {
		t.Fatalf("wire bytes = %v, want %v", got, want)
	}
	action, reason, err := readControlVerdict(&w.buf)
	if err != nil || action != "redact" || reason != "pii" {
		t.Fatalf("readControlVerdict = (%q,%q,%v), want (redact,pii,nil)", action, reason, err)
	}
}

// TestWriteControlVerdictRejectsOversizedStrings keeps the length guards that
// writeStr used to apply on this path: the u16 length prefix cannot carry more,
// and an over-long field must error rather than truncate on the wire.
func TestWriteControlVerdictRejectsOversizedStrings(t *testing.T) {
	long := string(make([]byte, maxCtlString+1))
	var w countingWriter
	if err := writeControlVerdict(&w, long, "ok"); err == nil {
		t.Fatal("expected an error for an oversized action")
	}
	if err := writeControlVerdict(&w, "ok", long); err == nil {
		t.Fatal("expected an error for an oversized reason")
	}
	if w.writes != 0 {
		t.Fatalf("a rejected verdict wrote %d times, want 0 (no partial frame)", w.writes)
	}
}
