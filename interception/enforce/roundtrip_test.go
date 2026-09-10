package enforce

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
)

// TestRedactRoundTrip proves the whole pipeline: normalize a real body to find a
// prompt span, redact that span, and confirm the rewritten body is still valid JSON.
func TestRedactRoundTrip(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"my key is SECRET"}]}`)
	ir, err := normalize.Normalize("id", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", body)
	if err != nil {
		t.Fatal(err)
	}
	if len(ir.PromptSpans) != 1 {
		t.Fatalf("want 1 span, got %+v", ir.PromptSpans)
	}
	var buf bytes.Buffer
	if err := RewriteBody(&buf, ir.Body, []model.Redaction{{Span: ir.PromptSpans[0]}}); err != nil {
		t.Fatal(err)
	}
	// Still valid JSON, and the content is fully replaced by the marker.
	var v struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("rewritten body invalid JSON: %v (%q)", err, buf.Bytes())
	}
	if v.Messages[0].Content != "[REDACTED]" {
		t.Fatalf("content = %q, want [REDACTED]", v.Messages[0].Content)
	}
}
