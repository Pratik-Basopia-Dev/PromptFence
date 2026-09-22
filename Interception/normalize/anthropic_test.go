package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

func normAnthropic(t *testing.T, body string) model.InterceptRequest {
	t.Helper()
	ir, err := Normalize("id", model.SourceProxy, model.TargetAnthropic, "api.anthropic.com", "/v1/messages", []byte(body))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	return ir
}

func TestAnthropic_SystemStringAndStringContent(t *testing.T) {
	body := `{"model":"claude","system":"be nice","messages":[{"role":"user","content":"hi there"}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 2 {
		t.Fatalf("want 2 spans, got %+v", ir.PromptSpans)
	}
	if spanText(ir, ir.PromptSpans[0]) != "be nice" || spanText(ir, ir.PromptSpans[1]) != "hi there" {
		t.Fatalf("span text wrong")
	}
	if ir.Model != "claude" {
		t.Fatalf("model = %q", ir.Model)
	}
}

func TestAnthropic_SystemBlocksAndContentBlocks(t *testing.T) {
	body := `{"system":[{"type":"text","text":"sys one"}],
		"messages":[{"role":"user","content":[{"type":"text","text":"msg one"}]}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 2 ||
		spanText(ir, ir.PromptSpans[0]) != "sys one" ||
		spanText(ir, ir.PromptSpans[1]) != "msg one" {
		t.Fatalf("spans wrong: %+v", ir.PromptSpans)
	}
}

func TestAnthropic_InlineBase64Image(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"YWJj"}}
	]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 1 {
		t.Fatalf("want 1 attachment, got %+v", ir.Attachments)
	}
	a := ir.Attachments[0]
	if a.Kind != model.AttachInlineBase64 || a.MIME != "image/jpeg" ||
		string(ir.Body[a.Span.Offset:a.Span.End()]) != "YWJj" {
		t.Fatalf("attachment wrong: %+v", a)
	}
}

func TestAnthropic_URLSourceAndUnknownSource(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image","source":{"type":"url","url":"https://ex.com/a.png"}},
		{"type":"document","source":{"type":"weird"}}
	]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 2 {
		t.Fatalf("want 2, got %+v", ir.Attachments)
	}
	if ir.Attachments[0].Kind != model.AttachExternalURL {
		t.Fatalf("want external url, got %+v", ir.Attachments[0])
	}
	if ir.Attachments[1].Kind != model.AttachUnknown {
		t.Fatalf("want unknown, got %+v", ir.Attachments[1])
	}
}

func TestAnthropic_MissingMessages(t *testing.T) {
	_, err := Normalize("id", model.SourceProxy, model.TargetAnthropic, "api.anthropic.com", "/v1/messages", []byte(`{"model":"claude","system":"test"}`))
	if err == nil {
		t.Fatalf("expected error for Anthropic body with no messages array")
	}
}

func TestAnthropic_EmptyContent(t *testing.T) {
	// Message with empty content string should produce no spans.
	body := `{"messages":[{"role":"user","content":""}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 0 {
		t.Fatalf("want 0 spans for empty content, got %+v", ir.PromptSpans)
	}
}

func TestAnthropic_SystemBlocksNonText(t *testing.T) {
	// System block with non-text type should be skipped.
	body := `{"system":[{"type":"other","data":"x"}],"messages":[{"role":"user","content":"hi"}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "hi" {
		t.Fatalf("want 1 span 'hi', got %+v", ir.PromptSpans)
	}
}

func TestAnthropic_UnrecognizedBlockTypeSkipped(t *testing.T) {
	// Block with unrecognized type and no source key should be skipped.
	body := `{"messages":[{"role":"user","content":[
		{"type":"weird_block","data":"foo"},
		{"type":"text","text":"visible"}
	]}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "visible" {
		t.Fatalf("want 1 span 'visible', got %+v", ir.PromptSpans)
	}
	// No attachments since "data" is not an attachment key (not "source").
	if len(ir.Attachments) != 0 {
		t.Fatalf("want 0 attachments, got %+v", ir.Attachments)
	}
}

func TestAnthropic_UnrecognizedBlockWithSource(t *testing.T) {
	// Unrecognized block type but with a source key -> AttachUnknown.
	body := `{"messages":[{"role":"user","content":[
		{"type":"weird_block","source":{"type":"url","url":"https://ex.com/x.png"}},
		{"type":"text","text":"visible"}
	]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
	// Span should be in-bounds (the whole block).
	a := ir.Attachments[0]
	if a.Span.Offset < 0 || a.Span.End() > len(ir.Body) {
		t.Fatalf("span out of bounds: %+v", a.Span)
	}
}

func TestAnthropic_BlockMissingTypeWithSource(t *testing.T) {
	// Block with no type field but with source key -> AttachUnknown (evasion).
	body := `{"messages":[{"role":"user","content":[
		{"source":{"type":"base64","media_type":"image/png","data":"YWJj"}},
		{"type":"text","text":"ok"}
	]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}

func TestAnthropic_EmptyBase64DataSkipped(t *testing.T) {
	// Empty base64 data payload should not produce an attachment (or a zeroed span).
	body := `{"messages":[{"role":"user","content":[
		{"type":"image","source":{"type":"base64","media_type":"image/png","data":""}},
		{"type":"text","text":"ok"}
	]}]}`
	ir := normAnthropic(t, body)
	// No attachments recorded for empty payload.
	if len(ir.Attachments) != 0 {
		t.Fatalf("want 0 attachments for empty data, got %+v", ir.Attachments)
	}
}

func TestAnthropic_NonObjectMessage(t *testing.T) {
	// Messages array with non-object element should be skipped.
	body := `{"messages":[123,{"role":"user","content":"ok"}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "ok" {
		t.Fatalf("want 1 span 'ok', got %+v", ir.PromptSpans)
	}
}

func TestAnthropic_MessageWithoutContent(t *testing.T) {
	// Message without content field should be skipped.
	body := `{"messages":[{"role":"assistant"},{"role":"user","content":"hi"}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "hi" {
		t.Fatalf("want 1 span 'hi', got %+v", ir.PromptSpans)
	}
}

func TestAnthropic_Base64AttachmentMissingData(t *testing.T) {
	// Base64 attachment without data field should be classified as AttachUnknown.
	body := `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png"}}]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}

func TestAnthropic_URLAttachmentMissingURL(t *testing.T) {
	// URL attachment without url field should be classified as AttachUnknown.
	body := `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url"}}]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}
