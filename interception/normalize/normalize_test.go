package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

func TestSubsliceOffset(t *testing.T) {
	parent := []byte("HELLOWORLD")
	sub := parent[5:] // "WORLD" — shares parent's backing array
	if got := subsliceOffset(parent, sub); got != 5 {
		t.Fatalf("subsliceOffset = %d, want 5", got)
	}
	if got := subsliceOffset(parent, parent[0:0]); got != 0 {
		t.Fatalf("empty sub offset = %d, want 0", got)
	}
}

func TestDetectTarget(t *testing.T) {
	tests := map[string]model.Target{
		"api.anthropic.com": model.TargetAnthropic,
		"api.openai.com":    model.TargetOpenAI,
		"example.com":       model.TargetUnknown,
		"":                  model.TargetUnknown,
	}
	for host, want := range tests {
		if got := detectTarget(host); got != want {
			t.Fatalf("detectTarget(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestDetectTargetExported(t *testing.T) {
	cases := map[string]model.Target{
		"api.openai.com":    model.TargetOpenAI,
		"api.anthropic.com": model.TargetAnthropic,
		"example.com":       model.TargetUnknown,
		"127.0.0.1":         model.TargetUnknown,
	}
	for host, want := range cases {
		if got := DetectTarget(host); got != want {
			t.Errorf("DetectTarget(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestClassifyEndpoint(t *testing.T) {
	if got := classifyEndpoint(model.TargetOpenAI, "/v1/completions"); got != model.EndpointCompletion {
		t.Fatalf("legacy completions = %q, want completion", got)
	}
	if got := classifyEndpoint(model.TargetOpenAI, "/v1/chat/completions"); got != model.EndpointChat {
		t.Fatalf("chat completions = %q, want chat", got)
	}
	if got := classifyEndpoint(model.TargetAnthropic, "/v1/messages"); got != model.EndpointChat {
		t.Fatalf("messages = %q, want chat", got)
	}
}

func TestNormalize_UnknownTargetIsOpaque(t *testing.T) {
	// Unknown host => no parser runs, no spans, no error (S1/policy decides).
	ir, err := Normalize("id1", model.SourceProxy, model.TargetUnknown, "example.com", "/x", []byte(`{"anything":1}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ir.Target != model.TargetUnknown || len(ir.PromptSpans) != 0 {
		t.Fatalf("expected opaque unknown, got %+v", ir)
	}
	if ir.ID != "id1" || ir.Source != model.SourceProxy || ir.Host != "example.com" {
		t.Fatalf("metadata not carried through: %+v", ir)
	}
}

func TestNormalize_MalformedKnownBodyErrors(t *testing.T) {
	_, err := Normalize("id2", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(`{not json`))
	if err == nil {
		t.Fatalf("expected error for malformed OpenAI body")
	}
}

func TestNormalize_ExplicitTargetOverridesHost(t *testing.T) {
	// Local gateway forces the OpenAI parser even on a localhost host.
	ir, err := Normalize("id3", model.SourceLocalGateway, model.TargetOpenAI, "127.0.0.1:1234", "/v1/chat/completions",
		[]byte(`{"model":"local","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ir.Target != model.TargetOpenAI || len(ir.PromptSpans) != 1 {
		t.Fatalf("explicit target/parse failed: %+v", ir)
	}
}
