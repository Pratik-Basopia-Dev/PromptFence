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

func TestOpenAI_MissingMessages(t *testing.T) {
	_, err := Normalize("id", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(`{"model":"gpt-4o"}`))
	if err == nil {
		t.Fatalf("expected error for OpenAI body with no messages array")
	}
}

func TestOpenAI_EmptyContent(t *testing.T) {
	// Message with empty content string should produce no spans.
	body := `{"messages":[{"role":"user","content":""}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 0 {
		t.Fatalf("want 0 spans for empty content, got %+v", ir.PromptSpans)
	}
}

func TestOpenAI_UnrecognizedPartTypeSkipped(t *testing.T) {
	// A part with truly unknown type and no attachment keys should be skipped.
	body := `{"messages":[{"role":"user","content":[
		{"type":"unknown_part","data":"foo"},
		{"type":"text","text":"visible"}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "visible" {
		t.Fatalf("want 1 span 'visible', got %+v", ir.PromptSpans)
	}
	// No attachments since "data" is not an attachment key (not image_url/file).
	if len(ir.Attachments) != 0 {
		t.Fatalf("want 0 attachments, got %+v", ir.Attachments)
	}
}

func TestOpenAI_UnrecognizedPartWithAttachmentKey(t *testing.T) {
	// Unrecognized part type but with an attachment key (image_url) -> AttachUnknown.
	body := `{"messages":[{"role":"user","content":[
		{"type":"weird_type","image_url":{"url":"data:image/png;base64,YWJj"}},
		{"type":"text","text":"visible"}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
	// Span should be in-bounds (the whole part).
	a := ir.Attachments[0]
	if a.Span.Offset < 0 || a.Span.End() > len(ir.Body) {
		t.Fatalf("span out of bounds: %+v", a.Span)
	}
}

func TestOpenAI_PartMissingTypeWithAttachmentKey(t *testing.T) {
	// Part with no type field but with image_url key -> AttachUnknown (evasion).
	body := `{"messages":[{"role":"user","content":[
		{"image_url":{"url":"http://ex.com/a.png"}},
		{"type":"text","text":"ok"}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}

func TestOpenAI_UnrecognizedPartWithFileKey(t *testing.T) {
	// Unrecognized part type but with file key -> AttachUnknown.
	body := `{"messages":[{"role":"user","content":[
		{"type":"weird_file_type","file":{"file_data":"data:text/plain;base64,YWJj"}},
		{"type":"text","text":"ok"}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}

func TestOpenAI_MalformedContent(t *testing.T) {
	// Content array with non-object element should be skipped.
	body := `{"messages":[{"role":"user","content":[123,{"type":"text","text":"ok"}]}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "ok" {
		t.Fatalf("want 1 span 'ok', got %+v", ir.PromptSpans)
	}
}

func TestOpenAI_NonObjectMessage(t *testing.T) {
	// Messages array with non-object element should be skipped.
	body := `{"messages":[123,{"role":"user","content":"ok"}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "ok" {
		t.Fatalf("want 1 span 'ok', got %+v", ir.PromptSpans)
	}
}

func TestOpenAI_MessageWithoutContent(t *testing.T) {
	// Message without content field should be skipped.
	body := `{"messages":[{"role":"system"},{"role":"user","content":"hi"}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "hi" {
		t.Fatalf("want 1 span 'hi', got %+v", ir.PromptSpans)
	}
}

func TestOpenAI_ImageURLMissingURL(t *testing.T) {
	// image_url part without url field should be skipped.
	body := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{}},{"type":"text","text":"x"}]}]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "x" {
		t.Fatalf("want 1 span 'x', got %+v", ir.PromptSpans)
	}
}

func TestOpenAI_UnrecognizedURLScheme(t *testing.T) {
	// URL with unrecognized scheme should be classified as AttachUnknown.
	body := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"ftp://ex.com/file"}}]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}

func TestOpenAI_FilePartInlineBase64(t *testing.T) {
	// OpenAI file part with inline base64 data URI.
	body := `{"messages":[{"role":"user","content":[
		{"type":"file","file":{"file_data":"data:application/pdf;base64,aGVsbG8=","filename":"doc.pdf"}}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 {
		t.Fatalf("want 1 attachment, got %+v", ir.Attachments)
	}
	a := ir.Attachments[0]
	if a.Kind != model.AttachInlineBase64 || a.MIME != "application/pdf" || a.Name != "doc.pdf" {
		t.Fatalf("attachment meta wrong: %+v", a)
	}
	if got := string(ir.Body[a.Span.Offset:a.Span.End()]); got != "aGVsbG8=" {
		t.Fatalf("attachment span bytes = %q, want %q", got, "aGVsbG8=")
	}
}

func TestOpenAI_FilePartMissingData(t *testing.T) {
	// File part without file_data should be AttachUnknown.
	body := `{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"doc.pdf"}}]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
	// Span should be the whole file object (in-bounds).
	a := ir.Attachments[0]
	if a.Span.Offset < 0 || a.Span.End() > len(ir.Body) {
		t.Fatalf("span out of bounds: %+v", a.Span)
	}
}
