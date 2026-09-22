package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/promptfence/s0/model"
)

// irWith builds an InterceptRequest whose single prompt span covers the whole body.
func irWith(text string) model.InterceptRequest {
	body := []byte(`{"messages":[{"role":"user","content":"` + text + `"}]}`)
	start := strings.Index(string(body), text)
	return model.InterceptRequest{
		Target:      model.TargetOpenAI,
		Body:        body,
		PromptSpans: []model.Span{{Offset: start, Len: len(text)}},
	}
}

func TestStubAllow(t *testing.T) {
	v, err := NewStub().Evaluate(context.Background(), irWith("hello world"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Action != model.ActionAllow {
		t.Errorf("action = %q, want allow", v.Action)
	}
}

func TestStubWarn(t *testing.T) {
	v, _ := NewStub().Evaluate(context.Background(), irWith("this is internal only"))
	if v.Action != model.ActionWarn {
		t.Errorf("action = %q, want warn", v.Action)
	}
}

func TestStubBlock(t *testing.T) {
	v, _ := NewStub().Evaluate(context.Background(), irWith("this is CONFIDENTIAL"))
	if v.Action != model.ActionBlock {
		t.Errorf("action = %q, want block", v.Action)
	}
	if v.Reason == "" {
		t.Error("block verdict should carry a reason")
	}
}

func TestStubRedactSpansSecret(t *testing.T) {
	ir := irWith("key sk-ABCDEFGHIJKLMNOPQRSTUV here")
	v, _ := NewStub().Evaluate(context.Background(), ir)
	if v.Action != model.ActionRedact {
		t.Fatalf("action = %q, want redact", v.Action)
	}
	if len(v.Redactions) != 1 {
		t.Fatalf("redactions = %d, want 1", len(v.Redactions))
	}
	got := string(ir.Body[v.Redactions[0].Span.Offset:v.Redactions[0].Span.End()])
	if got != "sk-ABCDEFGHIJKLMNOPQRSTUV" {
		t.Errorf("redacted span = %q", got)
	}
}

func TestStubRedactSpansAWSKey(t *testing.T) {
	ir := irWith("aws key AKIAIOSFODNN7EXAMPLE here")
	v, _ := NewStub().Evaluate(context.Background(), ir)
	if v.Action != model.ActionRedact {
		t.Fatalf("action = %q, want redact", v.Action)
	}
	if len(v.Redactions) != 1 {
		t.Fatalf("redactions = %d, want 1", len(v.Redactions))
	}
	got := string(ir.Body[v.Redactions[0].Span.Offset:v.Redactions[0].Span.End()])
	if got != "AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("redacted span = %q", got)
	}
}

func TestStubRedactBeatsWarn(t *testing.T) {
	v, _ := NewStub().Evaluate(context.Background(), irWith("internal note sk-ABCDEFGHIJKLMNOPQRSTUV"))
	if v.Action != model.ActionRedact {
		t.Errorf("action = %q, want redact (redact outranks warn)", v.Action)
	}
}

func TestStubBlockBeatsRedact(t *testing.T) {
	v, _ := NewStub().Evaluate(context.Background(), irWith("CONFIDENTIAL sk-ABCDEFGHIJKLMNOPQRSTUV"))
	if v.Action != model.ActionBlock {
		t.Errorf("action = %q, want block (block outranks redact)", v.Action)
	}
}

func TestStubWarnIsCaseInsensitive(t *testing.T) {
	// The warn scan must keep matching regardless of case now that it no longer
	// lowercases a copy of the span.
	for _, text := range []string{"internal", "INTERNAL", "InTeRnAl", "an Internal doc"} {
		v, _ := NewStub().Evaluate(context.Background(), irWith(text))
		if v.Action != model.ActionWarn {
			t.Errorf("%q: action = %q, want warn", text, v.Action)
		}
	}
}

func TestStubWarnRejectsNearMisses(t *testing.T) {
	for _, text := range []string{"intern", "externally", "inter nal", "intzrnal"} {
		v, _ := NewStub().Evaluate(context.Background(), irWith(text))
		if v.Action != model.ActionAllow {
			t.Errorf("%q: action = %q, want allow", text, v.Action)
		}
	}
}

func TestStubBoundsRedactionCount(t *testing.T) {
	// A body that is nothing but credential-shaped tokens must not produce an
	// unbounded redaction list; it fails closed instead.
	var b strings.Builder
	for i := 0; i < maxRedactions+50; i++ {
		b.WriteString("sk-ABCDEFGHIJKLMNOPQRSTUV ")
	}
	v, err := NewStub().Evaluate(context.Background(), irWith(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if v.Action != model.ActionBlock {
		t.Fatalf("action = %q, want block past the redaction cap", v.Action)
	}
	if len(v.Redactions) != 0 {
		t.Errorf("block verdict carried %d redactions, want none", len(v.Redactions))
	}
}
