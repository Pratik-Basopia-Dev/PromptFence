package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "promptfence.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildServerValid(t *testing.T) {
	p := writeCfg(t, "gateway:\n  listen: \"127.0.0.1:8799\"\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"inprocess\"\n")
	srv, closer, cfg, err := buildServer([]string{"-config", p}, discard())
	if err != nil {
		t.Fatalf("buildServer: %v", err)
	}
	if srv.Addr != "127.0.0.1:8799" {
		t.Errorf("addr = %q", srv.Addr)
	}
	if cfg.Transport.Mode != "inprocess" {
		t.Errorf("mode = %q", cfg.Transport.Mode)
	}
	if closer != nil {
		t.Error("inprocess mode should have no transport closer")
	}
}

func TestBuildServerLocalHasCloser(t *testing.T) {
	p := writeCfg(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"local\"\n  local:\n    address: \"unix:///tmp/pf-test.sock\"\n")
	srv, closer, _, err := buildServer([]string{"-config", p}, discard())
	if err != nil {
		t.Fatalf("buildServer: %v", err)
	}
	_ = srv
	if closer == nil {
		t.Fatal("local mode should expose a transport closer")
	}
	if err := closer.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func TestBuildServerMissingConfig(t *testing.T) {
	if _, _, _, err := buildServer([]string{"-config", filepath.Join(t.TempDir(), "nope.yaml")}, discard()); err == nil {
		t.Fatal("expected error for missing config")
	}
}

func TestBuildServerUnknownMode(t *testing.T) {
	p := writeCfg(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"grpc\"\n")
	if _, _, _, err := buildServer([]string{"-config", p}, discard()); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestBuildServerBadUpstream(t *testing.T) {
	p := writeCfg(t, "gateway:\n  upstream: \"://bad\"\ntransport:\n  mode: \"inprocess\"\n")
	if _, _, _, err := buildServer([]string{"-config", p}, discard()); err == nil {
		t.Fatal("expected bad-upstream error")
	}
}

func TestBuildServerBadFlag(t *testing.T) {
	if _, _, _, err := buildServer([]string{"-nope"}, discard()); err == nil {
		t.Fatal("expected flag parse error")
	}
}

func TestRunReturnsServeError(t *testing.T) {
	// Invalid port -> ListenAndServe fails immediately -> run returns error.
	p := writeCfg(t, "gateway:\n  listen: \"127.0.0.1:99999\"\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"inprocess\"\n")
	if err := run([]string{"-config", p}, discard()); err == nil {
		t.Fatal("expected serve error for invalid port")
	}
}

func TestRunContextGracefulShutdown(t *testing.T) {
	// Ephemeral loopback port; cancel the context and expect a clean shutdown.
	p := writeCfg(t, "gateway:\n  listen: \"127.0.0.1:0\"\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"inprocess\"\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runContext(ctx, []string{"-config", p}, discard()) }()
	time.Sleep(100 * time.Millisecond) // let the server come up
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runContext did not shut down in time")
	}
}
