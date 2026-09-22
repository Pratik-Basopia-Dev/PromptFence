package logger

import (
	"testing"

	"go.uber.org/zap"
)

// DebugEnabled gates every per-request debug record in the surfaces, so a wrong
// answer either silences diagnostics in production or makes the hot path pay for
// fields it discards.
func TestDebugEnabledTracksConfiguredLevel(t *testing.T) {
	for _, tc := range []struct {
		level string
		want  bool
	}{
		{"debug", true},
		{"info", false},
		{"warn", false},
		{"error", false},
	} {
		l, err := Init(Config{Level: tc.level, FilePath: t.TempDir() + "/x.log"})
		if err != nil {
			t.Fatalf("Init(%q): %v", tc.level, err)
		}
		if got := l.DebugEnabled(); got != tc.want {
			t.Errorf("level %q: DebugEnabled()=%v, want %v", tc.level, got, tc.want)
		}
		// The package-level accessor must agree: Init publishes the global.
		if got := DebugEnabled(); got != tc.want {
			t.Errorf("level %q: package DebugEnabled()=%v, want %v", tc.level, got, tc.want)
		}
	}
}

// A child logger must keep the parent's answer. Surfaces are handed a With()
// child (component fields), and if that lost the flag every debug record in the
// process would silently disappear.
func TestDebugEnabledSurvivesWith(t *testing.T) {
	l, err := Init(Config{Level: "debug", FilePath: t.TempDir() + "/x.log"})
	if err != nil {
		t.Fatal(err)
	}
	child := l.With(zap.String("component", "gateway")).With(zap.Int("depth", 2))
	if !child.DebugEnabled() {
		t.Fatal("With() child lost DebugEnabled")
	}
}

// The no-op logger must report debug off, so library defaults (logger.Nop()) do
// not make callers build fields that go nowhere.
func TestNopDebugDisabled(t *testing.T) {
	if Nop().DebugEnabled() {
		t.Fatal("Nop().DebugEnabled() = true, want false")
	}
}
