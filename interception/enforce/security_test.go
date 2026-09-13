package enforce

import (
	"bytes"
	"math"
	"testing"

	"github.com/promptfence/s0/model"
)

// A hostile/broken S1 could send a redaction span whose Offset+Len overflows
// int64 so that End() wraps negative and slips past a naive bounds check,
// panicking the write loop. RewriteBody must reject it before writing anything.
func TestRewriteBodyRejectsOverflowSpan(t *testing.T) {
	body := []byte("hello world")
	cases := []model.Span{
		{Offset: math.MaxInt64, Len: math.MaxInt64},
		{Offset: math.MaxInt64, Len: 1},
		{Offset: 1, Len: math.MaxInt64},
	}
	for _, sp := range cases {
		var buf bytes.Buffer
		err := RewriteBody(&buf, body, []model.Redaction{{Span: sp}})
		if err == nil {
			t.Errorf("span %+v: expected out-of-bounds error", sp)
		}
		if buf.Len() != 0 {
			t.Errorf("span %+v: nothing should be written on failure, got %q", sp, buf.Bytes())
		}
	}
}

// The verdict is untrusted input (in grpc mode S1 may be off-box), so the number of
// spans must be bounded before we allocate and sort a copy of them.
func TestRewriteBodyRejectsTooManyRedactions(t *testing.T) {
	body := bytes.Repeat([]byte("a"), 16)
	rs := make([]model.Redaction, maxRedactions+1)
	var buf bytes.Buffer
	if err := RewriteBody(&buf, body, rs); err == nil {
		t.Fatal("expected a ceiling error for maxRedactions+1 spans")
	}
	if buf.Len() != 0 {
		t.Fatalf("nothing should be written on failure, got %q", buf.Bytes())
	}
}

// A replacement is a marker, not a payload: an unbounded one would let a verdict
// inflate the forwarded body past the max_body_bytes we admitted.
func TestRewriteBodyRejectsOversizedReplacement(t *testing.T) {
	body := []byte("hello world")
	repl := bytes.Repeat([]byte("x"), maxReplacementBytes+1)
	var buf bytes.Buffer
	err := RewriteBody(&buf, body, []model.Redaction{{Span: model.Span{Offset: 0, Len: 5}, Replacement: repl}})
	if err == nil {
		t.Fatal("expected a ceiling error for an oversized replacement")
	}
	if buf.Len() != 0 {
		t.Fatalf("nothing should be written on failure, got %q", buf.Bytes())
	}
}

// jsonEscape cannot rescue invalid UTF-8: the rewritten body would be invalid JSON
// and the provider would reject it, so we must fail closed instead of forwarding.
func TestRewriteBodyRejectsInvalidUTF8Replacement(t *testing.T) {
	body := []byte(`{"a":"hello"}`)
	var buf bytes.Buffer
	err := RewriteBody(&buf, body, []model.Redaction{
		{Span: model.Span{Offset: 7, Len: 5}, Replacement: []byte{0xff, 0xfe}},
	})
	if err == nil {
		t.Fatal("expected an error for an invalid-UTF-8 replacement")
	}
	if buf.Len() != 0 {
		t.Fatalf("nothing should be written on failure, got %q", buf.Bytes())
	}
}
