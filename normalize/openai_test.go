package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

// spanText returns the body bytes a span points at — the proof that offsets are right.
func spanText(ir model.InterceptRequest, s model.Span) string {
	return string(ir.Body[s.Offset:s.End()])
}

func normOpenAI(t *testing.T, body string) model.InterceptRequest {
	t.Helper()
	ir, err := Normalize("id", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(body))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	return ir
}

func TestOpenAI_StringContent(t *testing.T) {
	ir := normOpenAI(t, `{"model":"gpt-4o","messages":[{"role":"user","content":"hello world"}]}`)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "hello world" {
		t.Fatalf("spans = %+v", ir.PromptSpans)
	}
	if ir.Model != "gpt-4o" {
		t.Fatalf("model = %q", ir.Model)
	}
}

func TestOpenAI_MultiMessageAndTextParts(t *testing.T) {
	body := `{"messages":[
		{"role":"system","content":"be brief"},
		{"role":"user","content":[{"type":"text","text":"look here"}]}
	]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 2 {
		t.Fatalf("want 2 spans, got %+v", ir.PromptSpans)
	}
	if spanText(ir, ir.PromptSpans[0]) != "be brief" || spanText(ir, ir.PromptSpans[1]) != "look here" {
		t.Fatalf("span text wrong: %q, %q", spanText(ir, ir.PromptSpans[0]), spanText(ir, ir.PromptSpans[1]))
	}
}

func TestOpenAI_InlineBase64Image(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 {
		t.Fatalf("want 1 attachment, got %+v", ir.Attachments)
	}
	a := ir.Attachments[0]
	if a.Kind != model.AttachInlineBase64 || a.MIME != "image/png" {
		t.Fatalf("attachment meta wrong: %+v", a)
	}
	if got := string(ir.Body[a.Span.Offset:a.Span.End()]); got != "aGVsbG8=" {
		t.Fatalf("attachment span bytes = %q", got)
	}
}

func TestOpenAI_ExternalAndFileURLs(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image_url","image_url":{"url":"https://ex.com/a.png"}},
		{"type":"image_url","image_url":{"url":"file:///tmp/b.png"}}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 2 {
		t.Fatalf("want 2, got %+v", ir.Attachments)
	}
	if ir.Attachments[0].Kind != model.AttachExternalURL || ir.Attachments[0].URL != "https://ex.com/a.png" {
		t.Fatalf("external url wrong: %+v", ir.Attachments[0])
	}
	if ir.Attachments[1].Kind != model.AttachPath || ir.Attachments[1].Path != "/tmp/b.png" {
		t.Fatalf("file path wrong: %+v", ir.Attachments[1])
	}
}

func TestOpenAI_UnrecognizedImageURLIsUnknown(t *testing.T) {
	// A data: URI that is not base64 is attachment-shaped but unrecognized -> unknown, not dropped.
	body := `{"messages":[{"role":"user","content":[
		{"type":"image_url","image_url":{"url":"data:image/png,rawnotbase64"}}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}
