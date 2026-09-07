package model

import "testing"

// TestSpanEnd verifies End() returns Offset+Len — the exclusive end index used
// everywhere we slice Body[span.Offset:span.End()].
func TestSpanEnd(t *testing.T) {
	tests := []struct {
		name string
		span Span
		want int
	}{
		{"zero", Span{Offset: 0, Len: 0}, 0},
		{"simple", Span{Offset: 10, Len: 5}, 15},
		{"offset only", Span{Offset: 7, Len: 0}, 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.span.End(); got != tt.want {
				t.Fatalf("End() = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestEnumValues pins the string values (they show up in logs/audit; changing
// them silently would be a breaking change).
func TestEnumValues(t *testing.T) {
	if ActionBlock != "block" || TargetAnthropic != "anthropic" || EndpointChat != "chat" {
		t.Fatalf("enum string values changed unexpectedly")
	}
	if AttachInlineBase64 != "inline_base64" {
		t.Fatalf("attachment kind value changed unexpectedly")
	}
}
