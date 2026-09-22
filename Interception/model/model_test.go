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

// TestSourceValues pins the capture-surface tags. They are part of the S0->S1
// wire and appear in audit logs, so a silent rename would break both.
func TestSourceValues(t *testing.T) {
	want := map[Source]string{
		SourceLocalGateway: "local_gateway",
		SourceProxy:        "proxy",
		SourceBrowser:      "browser",
		SourceMCP:          "mcp",
	}
	for src, s := range want {
		if string(src) != s {
			t.Errorf("Source %q = %q, want %q", s, string(src), s)
		}
	}
}

// TestSourceFromString covers the round-trip for every known surface plus the
// fail-closed path for an unknown tag.
func TestSourceFromString(t *testing.T) {
	known := []Source{
		SourceLocalGateway, SourceProxy, SourceBrowser, SourceMCP,
	}
	for _, src := range known {
		got, ok := SourceFromString(string(src))
		if !ok || got != src {
			t.Errorf("SourceFromString(%q) = (%q, %v), want (%q, true)", src, got, ok, src)
		}
	}
	// The retired hook/ide/cli surface tags must no longer be recognized: a
	// request carrying one fails closed rather than being attributed to a surface.
	for _, bad := range []string{"", "unknown", "Browser", "http", "gateway", "hook", "ide", "cli"} {
		if got, ok := SourceFromString(bad); ok || got != "" {
			t.Errorf("SourceFromString(%q) = (%q, %v), want (\"\", false)", bad, got, ok)
		}
	}
}
