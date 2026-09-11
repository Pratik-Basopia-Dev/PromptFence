package main

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestDefaultCADir covers both the resolved-config-dir path and the
// working-directory fallback (when no user config dir can be determined).
func TestDefaultCADir(t *testing.T) {
	t.Run("uses user config dir when available", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("env-driven config dir control is unix-specific")
		}
		t.Setenv("XDG_CONFIG_HOME", "/custom/xdg/config")
		dir := defaultCADir()
		want := filepath.Join("/custom/xdg/config", "promptfence", "ca")
		if dir != want {
			t.Fatalf("defaultCADir = %q, want %q", dir, want)
		}
	})

	t.Run("falls back to working dir when no config dir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("cannot force UserConfigDir to fail on windows via env")
		}
		// On unix, UserConfigDir fails only when both XDG_CONFIG_HOME and HOME
		// are empty; then defaultCADir must fall back to the working directory.
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("HOME", "")
		dir := defaultCADir()
		want := filepath.Join(".", "promptfence", "ca")
		if dir != want {
			t.Fatalf("defaultCADir = %q, want %q", dir, want)
		}
	})

	t.Run("always non-empty and namespaced", func(t *testing.T) {
		dir := defaultCADir()
		if dir == "" {
			t.Fatal("defaultCADir returned empty string")
		}
		if !strings.HasSuffix(dir, filepath.Join("promptfence", "ca")) {
			t.Errorf("defaultCADir = %q, should end with promptfence/ca", dir)
		}
	})
}
