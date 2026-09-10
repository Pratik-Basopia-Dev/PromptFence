package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestDemoRunsAcrossProcesses runs the full demo, which spawns cmd/s1 as a child.
// It is slow (compiles+runs the child via `go run`) so it is gated on -short.
func TestDemoRunsAcrossProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process-spawning demo test in -short mode")
	}
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatalf("run: %v", err)
	}
	s := out.String()
	for _, want := range []string{"ALLOW", "WARN", "REDACT", "BLOCK", "[REDACTED]", "upstream never contacted"} {
		if !strings.Contains(s, want) {
			t.Errorf("demo output missing %q\n---\n%s", want, s)
		}
	}
	// The secret appears in the "sent to gateway" line (that's the input),
	// but must NOT appear on any "upstream saw" line (proving redaction worked).
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "upstream saw") && strings.Contains(line, "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123") {
			t.Errorf("secret leaked to upstream: %q", line)
		}
	}
}
