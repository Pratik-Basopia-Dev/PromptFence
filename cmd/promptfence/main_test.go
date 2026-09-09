package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "promptfence.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildServerValid(t *testing.T) {
	p := writeCfg(t, "gateway:\n  listen: \"127.0.0.1:8799\"\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"local\"\n")
	srv, cfg, err := buildServer([]string{"-config", p})
	if err != nil {
		t.Fatalf("buildServer: %v", err)
	}
	if srv.Addr != "127.0.0.1:8799" {
		t.Errorf("addr = %q", srv.Addr)
	}
	if cfg.Transport.Mode != "local" {
		t.Errorf("mode = %q", cfg.Transport.Mode)
	}
}

func TestBuildServerMissingConfig(t *testing.T) {
	if _, _, err := buildServer([]string{"-config", filepath.Join(t.TempDir(), "nope.yaml")}); err == nil {
		t.Fatal("expected error for missing config")
	}
}

func TestBuildServerGRPCMode(t *testing.T) {
	p := writeCfg(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"grpc\"\n")
	if _, _, err := buildServer([]string{"-config", p}); err == nil {
		t.Fatal("expected grpc-not-implemented error")
	}
}

func TestBuildServerBadUpstream(t *testing.T) {
	p := writeCfg(t, "gateway:\n  upstream: \"://bad\"\ntransport:\n  mode: \"local\"\n")
	if _, _, err := buildServer([]string{"-config", p}); err == nil {
		t.Fatal("expected bad-upstream error")
	}
}

func TestBuildServerBadFlag(t *testing.T) {
	if _, _, err := buildServer([]string{"-nope"}); err == nil {
		t.Fatal("expected flag parse error")
	}
}

func TestRunReturnsServeError(t *testing.T) {
	// Invalid port -> ListenAndServe fails immediately -> run returns error.
	p := writeCfg(t, "gateway:\n  listen: \"127.0.0.1:99999\"\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"local\"\n")
	if err := run([]string{"-config", p}); err == nil {
		t.Fatal("expected serve error for invalid port")
	}
}
