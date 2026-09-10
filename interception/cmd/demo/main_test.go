package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestRun drives the full demo and asserts each action's observable outcome,
// including the security-critical one: the API key must never appear in what the
// upstream received.
func TestRun(t *testing.T) {
	var buf bytes.Buffer
	if err := run(&buf); err != nil {
		t.Fatalf("run: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"=== ALLOW",
		"=== WARN",
		"=== REDACT",
		"=== BLOCK",
		"gateway status  : 200",                 // allow forwarded
		"gateway status  : 403",                 // block refused
		"notice header   : PromptFence warning", // warn notice
		"notice header   : PromptFence redacted sensitive data", // redact notice
		"[REDACTED]",               // key replaced on the wire
		"upstream never contacted", // block path
	} {
		if !strings.Contains(out, want) {
			t.Errorf("demo output missing %q\n---\n%s", want, out)
		}
	}

	// The raw secret must never survive to the upstream. It appears once (in the
	// "sent to gateway" line for REDACT); it must not appear on an "upstream saw"
	// line.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "upstream saw") && strings.Contains(line, "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123") {
			t.Errorf("secret leaked to upstream: %q", line)
		}
	}
}
