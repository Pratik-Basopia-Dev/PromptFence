package wire

import (
	"testing"

	"github.com/promptfence/s0/model"
)

// TestNegativeSpanRoundTrips pins the signed-varint choice for span fields. A
// hostile or buggy S1 can send negative offsets/lengths; the codec must NOT
// silently mangle them (e.g. treat them as unsigned), because the *downstream*
// bounds checks in validateRequest/RewriteBody are what reject them — and they
// can only reject a value the codec reproduced faithfully.
func TestNegativeSpanRoundTrips(t *testing.T) {
	ir := model.InterceptRequest{
		Body: []byte("body"),
		PromptSpans: []model.Span{
			{Offset: -5, Len: -1},
			{Offset: -1 << 40, Len: -1 << 40}, // large negatives must survive too
		},
	}
	got, err := DecodeRequest(EncodeRequest(ir))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.PromptSpans) != 2 {
		t.Fatalf("spans = %d, want 2", len(got.PromptSpans))
	}
	for i, want := range ir.PromptSpans {
		if got.PromptSpans[i] != want {
			t.Errorf("span[%d] = %+v, want %+v (signed varint not preserved)", i, got.PromptSpans[i], want)
		}
	}
}

// TestNegativeRedactionSpanRoundTrips is the verdict-side twin: redaction spans
// also use signed varints and must round-trip a negative offset unchanged.
func TestNegativeRedactionSpanRoundTrips(t *testing.T) {
	v := model.Verdict{
		Action: model.ActionRedact,
		Redactions: []model.Redaction{
			{Span: model.Span{Offset: -7, Len: 3}, Replacement: []byte("x")},
		},
	}
	got, err := DecodeVerdict(EncodeVerdict(v))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Redactions[0].Span != (model.Span{Offset: -7, Len: 3}) {
		t.Fatalf("redaction span = %+v, want {-7 3}", got.Redactions[0].Span)
	}
}

// TestVerdictManyRedactionsAndFindings exercises the two capHint call sites that
// TestDecodeManySpans (request spans) does not: a verdict whose redaction and
// finding counts both exceed maxPrealloc must still decode every element, with
// append growing past the clamped pre-allocation.
func TestVerdictManyRedactionsAndFindings(t *testing.T) {
	const n = maxPrealloc + 500 // > the pre-alloc clamp on both slices
	v := model.Verdict{Action: model.ActionRedact}
	for i := 0; i < n; i++ {
		v.Redactions = append(v.Redactions, model.Redaction{Span: model.Span{Offset: 0, Len: 0}})
		v.Findings = append(v.Findings, model.FindingMeta{Category: "c", Rule: "r"})
	}
	got, err := DecodeVerdict(EncodeVerdict(v))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.Redactions) != n {
		t.Errorf("redactions = %d, want %d", len(got.Redactions), n)
	}
	if len(got.Findings) != n {
		t.Errorf("findings = %d, want %d", len(got.Findings), n)
	}
}

// TestCapHintClampsButAppendGrows is a direct unit check of the pre-alloc guard:
// counts above maxPrealloc are clamped (bounding attacker-driven allocation),
// while counts at or below pass through unchanged.
func TestCapHintClampsButAppendGrows(t *testing.T) {
	if got := capHint(maxPrealloc + 1); got != maxPrealloc {
		t.Errorf("capHint(maxPrealloc+1) = %d, want %d", got, maxPrealloc)
	}
	if got := capHint(10); got != 10 {
		t.Errorf("capHint(10) = %d, want 10", got)
	}
	if got := capHint(0); got != 0 {
		t.Errorf("capHint(0) = %d, want 0", got)
	}
}
