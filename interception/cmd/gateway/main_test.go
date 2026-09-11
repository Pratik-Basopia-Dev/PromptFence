package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/transport"
)

// freeAddr returns a currently-free loopback address for the gateway to bind.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// writeConfig writes a minimal shared_memory config pointing at dir's socket/arena.
func writeConfig(t *testing.T, dir, listen string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "pf.yaml")
	body := "gateway:\n" +
		"  listen: \"" + listen + "\"\n" +
		"  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n" +
		"    control_socket: \"unix://" + filepath.Join(dir, "ctl.sock") + "\"\n" +
		"    arena_path: \"" + filepath.Join(dir, "arena") + "\"\n" +
		"    slots: 2\n    slot_bytes: 10485760\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

// waitForHTTP blocks until the gateway accepts a connection at base or times out.
func waitForHTTP(t *testing.T, base string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(base + "/"); err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("gateway did not start listening")
}

// TestRunServesEnforcesAndShutsDown wires the standalone gateway to a real S1
// (stub engine), proves it enforces a BLOCK end-to-end over the standalone
// binary, then shuts down cleanly on SIGTERM.
func TestRunServesEnforcesAndShutsDown(t *testing.T) {
	dir := t.TempDir()
	listen := freeAddr(t)
	cfgPath := writeConfig(t, dir, listen)

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := transport.Serve(cfg.Transport, engine.NewStub())
	if err != nil {
		t.Fatalf("serve s1: %v", err)
	}
	defer s1.Close()

	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- run(cfgPath, logger.DefaultConfig(), stop) }()

	base := "http://" + listen
	waitForHTTP(t, base)

	// A BLOCK request never contacts the upstream, so no upstream is needed.
	body := `{"model":"m","messages":[{"role":"user","content":"this is CONFIDENTIAL data"}]}`
	resp, err := http.Post(base+"/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("BLOCK: got status %d, want 403", resp.StatusCode)
	}
	if resp.Header.Get("X-PromptFence-Blocked") != "1" {
		t.Fatalf("BLOCK: missing X-PromptFence-Blocked header")
	}

	stop <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not shut down")
	}
}

// TestRunListenError: if the listen address is already occupied, run surfaces
// the ListenAndServe error instead of hanging or returning nil.
func TestRunListenError(t *testing.T) {
	dir := t.TempDir()
	// Keep a listener bound to the address so the gateway cannot bind it.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfgPath := writeConfig(t, dir, occupied.Addr().String())

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := transport.Serve(cfg.Transport, engine.NewStub())
	if err != nil {
		t.Fatalf("serve s1: %v", err)
	}
	defer s1.Close()

	if err := run(cfgPath, logger.DefaultConfig(), make(chan os.Signal, 1)); err == nil {
		t.Fatal("expected a ListenAndServe error on an occupied port")
	}
}

// TestRunBadConfig: a missing config file is a startup error, not a hang.
func TestRunBadConfig(t *testing.T) {
	err := run(filepath.Join(t.TempDir(), "nope.yaml"), logger.DefaultConfig(), make(chan os.Signal, 1))
	if err == nil {
		t.Fatal("expected error for missing config")
	}
}

// TestRunDialTimeout: with no S1 up, run gives up after s1ConnectBudget and
// returns a wrapped dial error (fail-fast rather than hang forever).
func TestRunDialTimeout(t *testing.T) {
	orig := s1ConnectBudget
	s1ConnectBudget = 300 * time.Millisecond
	defer func() { s1ConnectBudget = orig }()

	dir := t.TempDir()
	cfgPath := writeConfig(t, dir, freeAddr(t)) // no S1 listening
	err := run(cfgPath, logger.DefaultConfig(), make(chan os.Signal, 1))
	if err == nil {
		t.Fatal("expected a dial error when S1 is down")
	}
	if !strings.Contains(err.Error(), "dial s1") {
		t.Fatalf("want a wrapped 'dial s1' error, got %v", err)
	}
}

// TestRunStopInterruptsDial: a shutdown signal during the dial-wait returns
// cleanly (nil), not an error, and does not wait out the full budget.
func TestRunStopInterruptsDial(t *testing.T) {
	orig := s1ConnectBudget
	s1ConnectBudget = 30 * time.Second // long, so the stop path is what returns
	defer func() { s1ConnectBudget = orig }()

	dir := t.TempDir()
	cfgPath := writeConfig(t, dir, freeAddr(t)) // no S1 listening
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- run(cfgPath, logger.DefaultConfig(), stop) }()

	time.Sleep(150 * time.Millisecond) // let run enter the retry loop
	stop <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean nil on stop-during-dial, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not return after stop during dial")
	}
}
