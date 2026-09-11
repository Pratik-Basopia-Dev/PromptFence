//go:build !windows

package main

import (
	"strings"
	"testing"
)

// TestExecChildEmptyArgv verifies the guard for an empty command vector.
func TestExecChildEmptyArgv(t *testing.T) {
	if err := execChild(nil, nil); err == nil {
		t.Fatal("expected error for empty argv")
	}
}

// TestExecChildLookupFails verifies that an unresolvable command returns a
// lookup error before any attempt to exec (so run does not replace the process
// with something that does not exist).
func TestExecChildLookupFails(t *testing.T) {
	err := execChild([]string{"this-command-definitely-does-not-exist-xyz123"}, nil)
	if err == nil {
		t.Fatal("expected error for a command that is not on PATH")
	}
	// exec.LookPath returns an error mentioning the executable name.
	if !strings.Contains(err.Error(), "this-command-definitely-does-not-exist-xyz123") {
		t.Fatalf("expected lookup error to name the command, got %v", err)
	}
}
