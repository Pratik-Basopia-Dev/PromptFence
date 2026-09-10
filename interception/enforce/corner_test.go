package enforce

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/promptfence/s0/model"
)

// TestRewriteBody_NULAndControlCharsEscaped pins the lowest control byte (0x00),
// which naive escapers drop or mis-encode. It must be emitted as a six-char
// unicode escape and the body must stay valid JSON that decodes back to the
// original bytes.
func TestRewriteBody_NULAndControlCharsEscaped(t *testing.T) {
	body := []byte(`{"m":"x"}`)
	// Replacement holds NUL, a tab, and 0x1f — every one is < 0x20 and must be
	// emitted as a \u00XX escape.
	repl := []byte{0x00, '\t', 0x1f}
	rs := []model.Redaction{{Span: model.Span{Offset: 6, Len: 1}, Replacement: repl}}
	got := rewrite(t, body, rs)

	if !bytes.Contains(got, []byte("\\u0000")) {
		t.Errorf("NUL byte not escaped as \\u0000: %q", got)
	}
	var v map[string]string
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatalf("rewritten body is not valid JSON: %v (%q)", err, got)
	}
	if v["m"] != string(repl) {
		t.Fatalf("decoded value = %q, want the raw control bytes back", v["m"])
	}
}

// TestRewriteBody_ControlCharBoundary is a sharp boundary check on the c < 0x20
// escape condition: 0x1f must be escaped, 0x20 (space) must pass through verbatim.
func TestRewriteBody_ControlCharBoundary(t *testing.T) {
	body := []byte(`{"m":"x"}`)

	got1f := rewrite(t, body, []model.Redaction{{Span: model.Span{Offset: 6, Len: 1}, Replacement: []byte{0x1f}}})
	if !bytes.Contains(got1f, []byte("\\u001f")) {
		t.Errorf("0x1f should be escaped: %q", got1f)
	}

	got20 := rewrite(t, body, []model.Redaction{{Span: model.Span{Offset: 6, Len: 1}, Replacement: []byte{0x20}}})
	// A literal space needs no escaping; the value is just " ".
	if bytes.Contains(got20, []byte("\\u0020")) {
		t.Errorf("0x20 (space) must not be escaped: %q", got20)
	}
	if want := []byte(`{"m":" "}`); !bytes.Equal(got20, want) {
		t.Errorf("space replacement = %q, want %q", got20, want)
	}
}

// TestRewriteBody_AdjacentSpansTouchingIsAllowed pins that a span starting exactly
// where the previous one ends (Offset == prevEnd) is NOT treated as overlap.
func TestRewriteBody_AdjacentSpansTouchingIsAllowed(t *testing.T) {
	body := []byte("ABCDEF")
	rs := []model.Redaction{
		{Span: model.Span{Offset: 1, Len: 2}, Replacement: []byte("x")}, // "BC"
		{Span: model.Span{Offset: 3, Len: 2}, Replacement: []byte("y")}, // "DE" (touches at 3)
	}
	got := rewrite(t, body, rs)
	if want := []byte("AxyF"); !bytes.Equal(got, want) {
		t.Fatalf("touching spans = %q, want %q", got, want)
	}
}
