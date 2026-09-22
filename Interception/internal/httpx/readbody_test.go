package httpx

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newReq(body string, contentLength int64) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	r.ContentLength = contentLength
	return r
}

func TestReadBodyReadsWholeBody(t *testing.T) {
	body := strings.Repeat("a", 4096)
	got, err := ReadBody(httptest.NewRecorder(), newReq(body, int64(len(body))), 1<<20)
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	if string(got) != body {
		t.Fatalf("got %d bytes, want %d", len(got), len(body))
	}
}

// A body exactly at the cap must be accepted: the cap is inclusive everywhere else
// in S0, and an off-by-one here would refuse legitimate requests.
func TestReadBodyAcceptsExactlyAtLimit(t *testing.T) {
	body := strings.Repeat("b", 1024)
	got, err := ReadBody(httptest.NewRecorder(), newReq(body, int64(len(body))), 1024)
	if err != nil {
		t.Fatalf("body exactly at the limit must be accepted: %v", err)
	}
	if len(got) != 1024 {
		t.Fatalf("got %d bytes, want 1024", len(got))
	}
}

func TestReadBodyRefusesOverLimit(t *testing.T) {
	body := strings.Repeat("c", 2048)
	if _, err := ReadBody(httptest.NewRecorder(), newReq(body, int64(len(body))), 1024); err == nil {
		t.Fatal("expected an over-limit error")
	}
}

// Content-Length is attacker-controlled: a huge value must not make us allocate
// past the cap, and a lying small value must not truncate the read.
func TestReadBodyIgnoresLyingContentLength(t *testing.T) {
	body := strings.Repeat("d", 5000)

	// Overstated (and absurd) Content-Length: capacity is clamped to maxBytes+1.
	r := newReq(body, 1<<40)
	got, err := ReadBody(httptest.NewRecorder(), r, 1<<20)
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	if len(got) != len(body) {
		t.Fatalf("got %d bytes, want %d", len(got), len(body))
	}
	if c := cap(got); int64(c) > (1<<20)+1 {
		t.Fatalf("allocated cap %d exceeds maxBytes+1", c)
	}

	// Understated Content-Length must not truncate: the reader, not the header,
	// decides where the body ends.
	got, err = ReadBody(httptest.NewRecorder(), newReq(body, 10), 1<<20)
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	if len(got) != len(body) {
		t.Fatalf("understated Content-Length truncated the body: %d != %d", len(got), len(body))
	}
}

func TestReadBodyUnlimitedWhenMaxBytesZero(t *testing.T) {
	body := strings.Repeat("e", 70000)
	got, err := ReadBody(httptest.NewRecorder(), newReq(body, int64(len(body))), 0)
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	if len(got) != len(body) {
		t.Fatalf("got %d bytes, want %d", len(got), len(body))
	}
}

func TestReadBodyLimitedDistinguishesOverLimitFromReadError(t *testing.T) {
	// Over the limit: a typed error the caller maps to 413.
	_, err := ReadBodyLimited(strings.NewReader(strings.Repeat("f", 100)), 100, 50)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("over-limit: got %v, want ErrBodyTooLarge", err)
	}

	// Exactly at the limit: accepted.
	got, err := ReadBodyLimited(strings.NewReader(strings.Repeat("g", 50)), 50, 50)
	if err != nil || len(got) != 50 {
		t.Fatalf("at-limit: %d bytes, err=%v", len(got), err)
	}

	// A transport failure is NOT reported as over-limit, so the caller can still
	// answer 502 rather than 413.
	_, err = ReadBodyLimited(&failReader{}, 10, 1024)
	if err == nil || errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("read failure: got %v, want a plain read error", err)
	}
}

func TestReadBodyLimitedUnlimitedWhenMaxBytesZero(t *testing.T) {
	body := bytes.Repeat([]byte("h"), 4096)
	got, err := ReadBodyLimited(bytes.NewReader(body), int64(len(body)), 0)
	if err != nil || len(got) != len(body) {
		t.Fatalf("got %d bytes, err=%v", len(got), err)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
