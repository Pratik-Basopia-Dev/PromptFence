package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/promptfence/s0/internal/logger"
)

func defaultLogConfig() logger.Config { return logger.DefaultConfig() }

func TestRunServesAndShutsDown(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pf.yaml")
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n" +
		"    control_socket: \"unix://" + filepath.Join(dir, "ctl.sock") + "\"\n" +
		"    arena_path: \"" + filepath.Join(dir, "arena") + "\"\n" +
		"    slots: 2\n    slot_bytes: 10485760\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- run(cfgPath, defaultLogConfig(), stop) }()

	// give it a moment to bind, then signal shutdown
	time.Sleep(200 * time.Millisecond)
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

func TestRunBadConfig(t *testing.T) {
	if err := run(filepath.Join(t.TempDir(), "nope.yaml"), defaultLogConfig(), make(chan os.Signal, 1)); err == nil {
		t.Fatal("expected error for missing config")
	}
}

// TestRunLoggerInitError confirms run() surfaces a logger.Init failure (here an
// invalid log level) rather than proceeding to serve.
func TestRunLoggerInitError(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pf.yaml")
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n" +
		"    control_socket: \"unix://" + filepath.Join(dir, "ctl.sock") + "\"\n" +
		"    arena_path: \"" + filepath.Join(dir, "arena") + "\"\n" +
		"    slots: 2\n    slot_bytes: 10485760\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := logger.DefaultConfig()
	bad.Level = "bogus"
	if err := run(cfgPath, bad, make(chan os.Signal, 1)); err == nil {
		t.Fatal("expected error for invalid log level")
	}
}

// TestS1mainFlagParseError confirms an unknown flag yields exit code 2.
func TestS1mainFlagParseError(t *testing.T) {
	if code := s1main([]string{"-nope"}, io.Discard); code != 2 {
		t.Errorf("s1main(bad flag) = %d, want 2", code)
	}
}

// TestS1mainRunError confirms a config load failure yields exit code 1 with an
// error line on stderr.
func TestS1mainRunError(t *testing.T) {
	var errOut bytes.Buffer
	missing := filepath.Join(t.TempDir(), "nope.yaml")
	if code := s1main([]string{"-config", missing}, &errOut); code != 1 {
		t.Fatalf("s1main(missing config) = %d, want 1", code)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("s1:")) {
		t.Errorf("stderr = %q, want an s1: error line", errOut.String())
	}
}
