package normalize

import (
	"strings"
	"testing"

	"github.com/promptfence/s0/model"
)

// TestOpenAI_SpanIsRawEscapedBytes pins the zero-copy contract: a prompt span
// points at the RAW bytes as they sit in the JSON body — escape sequences and
// all — never an unescaped copy. Downstream detection must see exactly what
// leaves on the wire, so an embedded `\"` stays two bytes, not one.
func TestOpenAI_SpanIsRawEscapedBytes(t *testing.T) {
	// In this Go raw string, \" and \n are literal backslash sequences: they are
	// the bytes the JSON body actually contains.
	body := `{"messages":[{"role":"user","content":"a\"b\nc"}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 1 {
		t.Fatalf("want 1 span, got %d", len(ir.PromptSpans))
	}
	got := spanText(ir, ir.PromptSpans[0])
	if want := `a\"b\nc`; got != want {
		t.Fatalf("span text = %q, want the raw (still-escaped) bytes %q", got, want)
	}
	// And it must NOT be the unescaped form.
	if strings.Contains(got, "\n") || strings.Contains(got, `a"b`) {
		t.Fatalf("span was unescaped (%q); normalize must not decode escapes", got)
	}
}

// TestOpenAI_SpanOffsetsAreByteNotRune guards the pointer-arithmetic offset
// computation against a rune-vs-byte regression. A multibyte character in an
// earlier text part shifts every later byte offset by more than one rune; if
// offsets were counted in runes the second span would slice the wrong bytes.
func TestOpenAI_SpanOffsetsAreByteNotRune(t *testing.T) {
	// "café" is 5 bytes but 4 runes (é = 2 bytes). "AFTER" follows in a second part.
	body := `{"messages":[{"role":"user","content":[` +
		`{"type":"text","text":"café"},` +
		`{"type":"text","text":"AFTER"}` +
		`]}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 2 {
		t.Fatalf("want 2 spans, got %d", len(ir.PromptSpans))
	}
	if got := spanText(ir, ir.PromptSpans[0]); got != "café" {
		t.Fatalf("first span = %q, want %q", got, "café")
	}
	if got := spanText(ir, ir.PromptSpans[1]); got != "AFTER" {
		t.Fatalf("second span = %q, want %q (byte offset drifted — rune vs byte?)", got, "AFTER")
	}
}

// TestOpenAI_InlineBase64SpanIsByteAccurate extends the byte-offset guarantee to
// attachment spans: the recorded span must slice out exactly the base64 payload
// even when a multibyte character precedes it in the same body.
func TestOpenAI_InlineBase64SpanIsByteAccurate(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[` +
		`{"type":"text","text":"café"},` +
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,QUJD"}}` +
		`]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 {
		t.Fatalf("want 1 attachment, got %d", len(ir.Attachments))
	}
	a := ir.Attachments[0]
	if a.Kind != model.AttachInlineBase64 {
		t.Fatalf("kind = %q, want inline_base64", a.Kind)
	}
	if got := spanText(ir, a.Span); got != "QUJD" {
		t.Fatalf("attachment span = %q, want the base64 payload %q", got, "QUJD")
	}
}

// --- resource ceilings -------------------------------------------------------

// TestNormalizeBoundsSpanCount asserts a body carrying more text spans than the
// ceiling is refused rather than normalized. Without the ceiling, a body of tiny
// messages produces hundreds of thousands of spans, and reqToProto then turns
// each into a heap-allocated proto message: tens of MB for one 8 MiB request.
func TestNormalizeBoundsSpanCount(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"messages":[`)
	for i := 0; i < maxSpans+10; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"role":"user","content":"x"}`)
	}
	b.WriteString(`]}`)

	_, err := Normalize("id", model.SourceBrowser, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(b.String()))
	if err == nil {
		t.Fatal("expected refusal past the span ceiling")
	}
}

// TestNormalizeAcceptsUpToSpanCeiling guards the other side of the bound: a body
// just under the ceiling must still normalize, so the limit cannot silently
// reject ordinary traffic.
func TestNormalizeAcceptsUpToSpanCeiling(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"messages":[`)
	for i := 0; i < 1000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"role":"user","content":"x"}`)
	}
	b.WriteString(`]}`)

	ir, err := Normalize("id", model.SourceBrowser, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(b.String()))
	if err != nil {
		t.Fatalf("a body well under the ceiling was refused: %v", err)
	}
	if len(ir.PromptSpans) != 1000 {
		t.Errorf("spans = %d, want 1000", len(ir.PromptSpans))
	}
}

// TestNormalizeBoundsAttachmentCount is the attachment-side equivalent.
func TestNormalizeBoundsAttachmentCount(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"messages":[{"role":"user","content":[`)
	for i := 0; i < maxAttachments+10; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"type":"image_url","image_url":{"url":"https://e.test/a.png"}}`)
	}
	b.WriteString(`]}]}`)

	if _, err := Normalize("id", model.SourceBrowser, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(b.String())); err == nil {
		t.Fatal("expected refusal past the attachment ceiling")
	}
}

// TestNormalizeBoundsJSONDepth asserts deep nesting is rejected by a depth
// ceiling rather than by exhausting the goroutine stack.
func TestNormalizeBoundsJSONDepth(t *testing.T) {
	depth := maxJSONDepth + 50
	body := []byte(`{"messages":[{"role":"user","content":"x"}],"x":` +
		strings.Repeat("[", depth) + strings.Repeat("]", depth) + `}`)
	if _, err := Normalize("id", model.SourceBrowser, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", body); err == nil {
		t.Fatal("expected refusal past the nesting ceiling")
	}
}

// TestNormalizeErrorsCarryNoBodyContent is a DLP guard: normalize errors reach
// the logs via zap.Error on some paths, so an error text that quoted the body
// (e.g. a duplicate key name, or a json.SyntaxError echoing input) would write
// prompt content into the log file the product promises never to contain it.
func TestNormalizeErrorsCarryNoBodyContent(t *testing.T) {
	const secret = "sk-SUPERSECRETVALUE12345"
	bodies := [][]byte{
		// duplicate key whose NAME is a secret
		[]byte(`{"messages":[{"role":"user","content":"hi"}],"` + secret + `":1,"` + secret + `":2}`),
		// syntax error adjacent to a secret
		[]byte(`{"messages":[{"role":"user","content":"` + secret + `"}],,}`),
		// deep nesting alongside a secret
		[]byte(`{"messages":[{"role":"user","content":"` + secret + `"}],"x":` +
			strings.Repeat("[", maxJSONDepth+10) + strings.Repeat("]", maxJSONDepth+10) + `}`),
	}
	for i, body := range bodies {
		_, err := Normalize("id", model.SourceBrowser, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", body)
		if err == nil {
			t.Fatalf("case %d: expected an error", i)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("case %d: error text leaked body content: %q", i, err.Error())
		}
	}
}
