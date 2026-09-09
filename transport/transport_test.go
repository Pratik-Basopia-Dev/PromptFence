package transport

import (
	"context"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

type fakeVerdicter struct{}

func (fakeVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionAllow}, nil
}

func TestNewLocalReturnsProvided(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: config.ModeLocal}}
	v, err := New(cfg, fakeVerdicter{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if v == nil {
		t.Fatal("expected a Verdicter")
	}
}

func TestNewLocalRequiresEngine(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: config.ModeLocal}}
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("expected error when local engine is nil")
	}
}

func TestNewGRPCNotImplemented(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: config.ModeGRPC}}
	if _, err := New(cfg, fakeVerdicter{}); err == nil {
		t.Fatal("expected not-implemented error for grpc mode")
	}
}
