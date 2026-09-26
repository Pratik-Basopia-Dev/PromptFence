package enforce

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/promptfence/s0/model"
)

// rewrite is a tiny helper: runs RewriteBody into a buffer and returns the bytes.
func rewrite(t *testing.T, body []byte, rs []model.Redaction) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := RewriteBody(&buf, body, rs); err != nil {
		t.Fatalf("RewriteBody returned error: %v", err)
	}
	return buf.Bytes()
}

func TestRewriteBody_NoRedactions_CopiesVerbatim(t *testing.T) {
	body := []byte(`{"a":"b"}`)
	if got := rewrite(t, body, nil); !bytes.Equal(got, body) {
		t.Fatalf("got %q, want %q", got, body)
	}
}

func TestRewriteBody_SingleSpan_DefaultMarker(t *testing.T) {
	body := []byte(`{"m":"SECRET"}`)
	// "SECRET" starts at index 6, length 6.
	rs := []model.Redaction{{Span: model.Span{Offset: 6, Len: 6}}}
	got := rewrite(t, body, rs)
	want := []byte(`{"m":"[REDACTED]"}`)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRewriteBody_SuppliedReplacement(t *testing.T) {
	body := []byte(`{"m":"SECRET"}`)
	rs := []model.Redaction{{Span: model.Span{Offset: 6, Len: 6}, Replacement: []byte("XX")}}
	if got := rewrite(t, body, rs); !bytes.Equal(got, []byte(`{"m":"XX"}`)) {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteBody_MultipleAdjacentAndEdges(t *testing.T) {
	// spans at the very start, adjacent, and at the very end.
	body := []byte("ABCDEFGH")
	rs := []model.Redaction{
		{Span: model.Span{Offset: 0, Len: 1}, Replacement: []byte("1")}, // A -> 1
		{Span: model.Span{Offset: 1, Len: 1}, Replacement: []byte("2")}, // B -> 2 (adjacent)
		{Span: model.Span{Offset: 7, Len: 1}, Replacement: []byte("9")}, // H -> 9 (end)
	}
	if got := rewrite(t, body, rs); !bytes.Equal(got, []byte("12CDEFG9")) {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteBody_UnsortedInputIsSorted(t *testing.T) {
	body := []byte("ABCDEFGH")
	rs := []model.Redaction{
		{Span: model.Span{Offset: 7, Len: 1}, Replacement: []byte("9")},
		{Span: model.Span{Offset: 0, Len: 1}, Replacement: []byte("1")},
	}
	if got := rewrite(t, body, rs); !bytes.Equal(got, []byte("1BCDEFG9")) {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteBody_ReplacementIsJSONEscaped(t *testing.T) {
	// A replacement containing a quote/backslash/newline must be escaped so the
	// rewritten body is still valid JSON.
	body := []byte(`{"m":"x"}`)
	rs := []model.Redaction{{Span: model.Span{Offset: 6, Len: 1}, Replacement: []byte("a\"b\\c\n")}}
	got := rewrite(t, body, rs)
	var v map[string]string
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatalf("rewritten body is not valid JSON: %v (%q)", err, got)
	}
	if v["m"] != "a\"b\\c\n" {
		t.Fatalf("decoded value = %q", v["m"])
	}
}

func TestRewriteBody_OutOfBounds(t *testing.T) {
	body := []byte("ABC")
	for _, r := range []model.Redaction{
		{Span: model.Span{Offset: -1, Len: 1}},
		{Span: model.Span{Offset: 0, Len: -1}},
		{Span: model.Span{Offset: 2, Len: 5}},
	} {
		if err := RewriteBody(&bytes.Buffer{}, body, []model.Redaction{r}); err == nil {
			t.Fatalf("expected out-of-bounds error for %v", r.Span)
		}
	}
}

func TestRewriteBody_Overlap(t *testing.T) {
	body := []byte("ABCDEF")
	rs := []model.Redaction{
		{Span: model.Span{Offset: 0, Len: 3}},
		{Span: model.Span{Offset: 2, Len: 2}},
	}
	if err := RewriteBody(&bytes.Buffer{}, body, rs); err == nil {
		t.Fatalf("expected overlap error")
	}
}

func TestRewriteBody_ZeroLengthSpanIsNoOp(t *testing.T) {
	// A redaction with Len==0 should be a no-op (not inject [REDACTED]).
	body := []byte(`{"m":"ABC"}`)
	rs := []model.Redaction{
		{Span: model.Span{Offset: 6, Len: 0}}, // zero-length at position 6
	}
	got := rewrite(t, body, rs)
	if !bytes.Equal(got, body) {
		t.Fatalf("zero-length span changed body: got %q, want %q", got, body)
	}
}

func TestBlockResponse_Shapes(t *testing.T) {
	tests := []struct {
		target model.Target
		check  func(t *testing.T, body []byte)
	}{
		{model.TargetAnthropic, func(t *testing.T, b []byte) {
			var v struct {
				Type  string `json:"type"`
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			if v.Type != "error" || v.Error.Message != "nope \"quote\"" {
				t.Fatalf("anthropic shape wrong: %q", b)
			}
		}},
		{model.TargetOpenAI, func(t *testing.T, b []byte) {
			var v struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			if v.Error.Message != "nope \"quote\"" {
				t.Fatalf("openai shape wrong: %q", b)
			}
		}},
		{model.TargetUnknown, func(t *testing.T, b []byte) {
			var v struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			if v.Error.Message != "nope \"quote\"" {
				t.Fatalf("unknown shape wrong: %q", b)
			}
		}},
	}
	for _, tt := range tests {
		status, body := BlockResponse(tt.target, `nope "quote"`)
		if status != 403 {
			t.Fatalf("status = %d, want 403", status)
		}
		tt.check(t, body)
	}
}

func TestNotice(t *testing.T) {
	tests := []struct {
		v    model.Verdict
		want string
	}{
		{model.Verdict{Action: model.ActionAllow}, ""},
		{model.Verdict{Action: model.ActionBlock}, ""},
		{model.Verdict{Action: model.ActionWarn, Reason: "PII"}, "PromptFence warning: PII"},
		{model.Verdict{Action: model.ActionWarn}, "PromptFence warning: this request may contain sensitive data."},
		{model.Verdict{Action: model.ActionRedact, Reason: "SSN"}, "PromptFence redacted sensitive data: SSN"},
		{model.Verdict{Action: model.ActionRedact}, "PromptFence redacted sensitive data before sending."},
	}
	for _, tt := range tests {
		if got := Notice(tt.v); got != tt.want {
			t.Fatalf("Notice(%+v) = %q, want %q", tt.v, got, tt.want)
		}
	}
}

// failWriter is an io.Writer that fails on the Nth write, used to prove
// RewriteBody surfaces writer errors instead of swallowing them.
// (The maintainer is from C++, where fwrite can return 0 but people ignore it.)
type failWriter struct {
	failAfter int // fail when callCount reaches this threshold
	callCount int // how many Write calls we've seen so far
}

func (fw *failWriter) Write(p []byte) (int, error) {
	fw.callCount++
	if fw.callCount > fw.failAfter {
		// Simulate a writer error (disk full, broken pipe, etc).
		return 0, bytes.ErrTooLarge
	}
	return len(p), nil
}

func TestRewriteBody_WriterError_BeforeRedaction(t *testing.T) {
	// If the writer fails when emitting the gap *before* a redaction span,
	// RewriteBody must surface that error (line 45-46 in enforce.go).
	body := []byte(`{"m":"SECRET"}`)
	rs := []model.Redaction{{Span: model.Span{Offset: 6, Len: 6}}}
	w := &failWriter{failAfter: 0} // fail on first Write (the gap before the span)
	err := RewriteBody(w, body, rs)
	if err == nil {
		t.Fatalf("expected error when writer fails before redaction, got nil")
	}
	if err != bytes.ErrTooLarge {
		t.Fatalf("got error %v, want ErrTooLarge", err)
	}
}

func TestRewriteBody_WriterError_DuringRedaction(t *testing.T) {
	// If the writer fails when emitting the *replacement* bytes at a redaction
	// span, RewriteBody must surface that error (line 52-53 in enforce.go).
	body := []byte(`{"m":"SECRET"}`)
	rs := []model.Redaction{{Span: model.Span{Offset: 6, Len: 6}}}
	w := &failWriter{failAfter: 1} // succeed on first Write (the gap), fail on second (replacement)
	err := RewriteBody(w, body, rs)
	if err == nil {
		t.Fatalf("expected error when writer fails during redaction, got nil")
	}
	if err != bytes.ErrTooLarge {
		t.Fatalf("got error %v, want ErrTooLarge", err)
	}
}

