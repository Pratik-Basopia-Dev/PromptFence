package main

import (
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
