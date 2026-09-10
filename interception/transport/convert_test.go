package transport

import (
	"reflect"
	"testing"

	"github.com/promptfence/s0/model"
)

func TestRequestRoundTrip(t *testing.T) {
	in := model.InterceptRequest{
		ID: "id1", Source: model.SourceLocalGateway, Target: model.TargetOpenAI,
		Endpoint: model.EndpointChat, Host: "h", Path: "/v1/chat/completions",
		Model: "gpt-4o", Body: []byte(`{"a":1}`),
		PromptSpans: []model.Span{{Offset: 1, Len: 2}, {Offset: 3, Len: 4}},
		Attachments: []model.AttachmentRef{
			{Name: "a", MIME: "text/plain", Kind: model.AttachInlineBase64, Span: model.Span{Offset: 5, Len: 6}},
			{Name: "b", Kind: model.AttachPath, Path: "/tmp/x"},
			{Name: "c", Kind: model.AttachExternalURL, URL: "https://x"},
			{Kind: model.AttachUnknown},
		},
	}
	got := reqFromProto(reqToProto(in))
	if !reflect.DeepEqual(in, got) {
		t.Fatalf("round trip mismatch:\n in=%+v\ngot=%+v", in, got)
	}
}

func TestRequestRoundTripEmpty(t *testing.T) {
	in := model.InterceptRequest{ID: "x"}
	got := reqFromProto(reqToProto(in))
	if got.ID != "x" || len(got.PromptSpans) != 0 || len(got.Attachments) != 0 || len(got.Body) != 0 {
		t.Fatalf("empty round trip wrong: %+v", got)
	}
}

func TestVerdictRoundTrip(t *testing.T) {
	in := model.Verdict{
		Action: model.ActionRedact, Reason: "why",
		Redactions: []model.Redaction{
			{Span: model.Span{Offset: 1, Len: 2}, Replacement: []byte("X")},
			{Span: model.Span{Offset: 3, Len: 4}}, // nil replacement
		},
		Findings: []model.FindingMeta{{Category: "secret", Rule: "r1"}},
	}
	got := verdictFromProto(verdictToProto(in))
	if !reflect.DeepEqual(in, got) {
		t.Fatalf("verdict round trip mismatch:\n in=%+v\ngot=%+v", in, got)
	}
}

func TestVerdictRoundTripEmpty(t *testing.T) {
	got := verdictFromProto(verdictToProto(model.Verdict{Action: model.ActionAllow}))
	if got.Action != model.ActionAllow || len(got.Redactions) != 0 || len(got.Findings) != 0 {
		t.Fatalf("empty verdict wrong: %+v", got)
	}
}
