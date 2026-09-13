package transport

import (
	"testing"

	"github.com/promptfence/s0/config"
)

func TestNewClientUnknownMode(t *testing.T) {
	if _, err := NewClient(config.TransportConfig{Mode: "nope"}); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestServeUnknownMode(t *testing.T) {
	if _, err := Serve(config.TransportConfig{Mode: "nope"}, 0, nil); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestServeNilEvaluator(t *testing.T) {
	if _, err := Serve(config.TransportConfig{Mode: config.ModeSharedMemory}, 0, nil); err == nil {
		t.Fatal("expected error for nil evaluator")
	}
}
