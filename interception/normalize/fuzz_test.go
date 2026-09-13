package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

// FuzzNormalize asserts the parser never panics and never returns a span or
// attachment range outside Body, for arbitrary input against both providers.
func FuzzNormalize(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"user","content":"hi"}]}`))
	f.Add([]byte(`{"system":"s","messages":[{"role":"user","content":[{"type":"text","text":"t"}]}]}`))
	f.Add([]byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,YWJj"}}]}]}`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))
	// Parser-differential corpus (B1): duplicate keys and trailing garbage must
	// fail closed rather than scan a subset of what a backend would send.
	f.Add([]byte(`{"messages":[{"role":"user","content":"a"}],"messages":[{"role":"user","content":"b"}]}`))
	f.Add([]byte(`{"messages":[{"role":"user","content":"a","content":"b"}]}`))
	f.Add([]byte(`{"messages":[{"role":"user","content":"hi"}]}{}`))

	check := func(t *testing.T, ir model.InterceptRequest) {
		for _, s := range ir.PromptSpans {
			if s.Offset < 0 || s.Len < 0 || s.End() > len(ir.Body) {
				t.Fatalf("prompt span %+v out of bounds (len %d)", s, len(ir.Body))
			}
		}
		for _, a := range ir.Attachments {
			if a.Kind == model.AttachInlineBase64 || a.Kind == model.AttachUnknown {
				if a.Span.Offset < 0 || a.Span.Len < 0 || a.Span.End() > len(ir.Body) {
					t.Fatalf("attachment span %+v out of bounds (len %d)", a.Span, len(ir.Body))
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, body []byte) {
		for _, target := range []model.Target{model.TargetOpenAI, model.TargetAnthropic} {
			ir, err := Normalize("f", model.SourceProxy, target, "host", "/v1/messages", body)
			if err != nil {
				continue // an error is a valid outcome; only panics/bad spans are bugs
			}
			check(t, ir)
		}
	})
}
