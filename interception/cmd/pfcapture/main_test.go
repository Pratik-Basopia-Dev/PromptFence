package main

import (
	"context"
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
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/transport"
)

// fakeClient is a no-op transport.Client for tests that don't need a real S1.
type fakeClient struct{}

func (fakeClient) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionAllow}, nil
}
func (fakeClient) Close() error { return nil }

// freeAddr returns a currently-free loopback address.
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

// writeConfig writes a config with the given capture block appended to a valid
// shared_memory base pointing at dir's socket/arena.
func writeConfig(t *testing.T, dir, gatewayListen, captureBlock string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "pf.yaml")
	body := "gateway:\n" +
		"  listen: \"" + gatewayListen + "\"\n" +
		"  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n" +
		"    control_socket: \"unix://" + filepath.Join(dir, "ctl.sock") + "\"\n" +
		"    arena_path: \"" + filepath.Join(dir, "arena") + "\"\n" +
		"    slots: 2\n    slot_bytes: 10485760\n" +
		captureBlock
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

// --- enabledSources gate -----------------------------------------------------

func TestEnabledSources(t *testing.T) {
	off := func() *bool { b := false; return &b }

	tests := []struct {
		name    string
		cap     config.CaptureConfig
		allowed []model.Source
		denied  []model.Source
	}{
		{
			name:    "all on (defaults)",
			cap:     config.CaptureConfig{},
			allowed: []model.Source{model.SourceBrowser, model.SourceHook, model.SourceIDE, model.SourceCLI, model.SourceMCP},
		},
		{
			name:    "only browser",
			cap:     config.CaptureConfig{Hooks: config.SurfaceConfig{Enabled: off()}, MCP: config.SurfaceConfig{Enabled: off()}},
			allowed: []model.Source{model.SourceBrowser},
			denied:  []model.Source{model.SourceHook, model.SourceMCP, model.SourceIDE},
		},
		{
			name:    "hooks admits legacy ide/cli tags",
			cap:     config.CaptureConfig{Browser: config.SurfaceConfig{Enabled: off()}, MCP: config.SurfaceConfig{Enabled: off()}},
			allowed: []model.Source{model.SourceHook, model.SourceIDE, model.SourceCLI},
			denied:  []model.Source{model.SourceBrowser, model.SourceMCP},
		},
		{
			name: "all cert-free off denies everything",
			cap: config.CaptureConfig{
				Browser: config.SurfaceConfig{Enabled: off()},
				Hooks:   config.SurfaceConfig{Enabled: off()},
				MCP:     config.SurfaceConfig{Enabled: off()},
			},
			denied: []model.Source{model.SourceBrowser, model.SourceHook, model.SourceMCP, model.SourceIDE, model.SourceCLI},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gate := enabledSources(tc.cap)
			for _, s := range tc.allowed {
				if !gate(s) {
					t.Errorf("source %q should be allowed", s)
				}
			}
			for _, s := range tc.denied {
				if gate(s) {
					t.Errorf("source %q should be denied", s)
				}
			}
		})
	}
}

// --- buildServers ------------------------------------------------------------

// serverNames returns the set of surface names buildServers produced.
func serverNames(servers []*namedServer) map[string]string {
	m := map[string]string{}
	for _, s := range servers {
		m[s.name] = s.srv.Addr
	}
	return m
}

func TestBuildServersSelectsEnabledSurfaces(t *testing.T) {
	caDir := t.TempDir()
	log := logger.Nop()

	loadCap := func(t *testing.T, block string) config.Config {
		dir := t.TempDir()
		cfg, err := config.Load(writeConfig(t, dir, freeAddr(t), block))
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		return cfg
	}

	t.Run("defaults start all three servers", func(t *testing.T) {
		cfg := loadCap(t, "")
		servers, err := buildServers(cfg, fakeClient{}, caDir, log)
		if err != nil {
			t.Fatal(err)
		}
		got := serverNames(servers)
		for _, name := range []string{"base_url", "ingest", "mitm"} {
			if _, ok := got[name]; !ok {
				t.Errorf("expected %q server, got %v", name, got)
			}
		}
		if got["base_url"] != cfg.Gateway.Listen {
			t.Errorf("base_url addr = %q, want gateway.listen %q", got["base_url"], cfg.Gateway.Listen)
		}
		if got["ingest"] != cfg.Capture.IngestListen {
			t.Errorf("ingest addr = %q, want %q", got["ingest"], cfg.Capture.IngestListen)
		}
	})

	t.Run("only cert-free ingest when others disabled", func(t *testing.T) {
		cfg := loadCap(t, "capture:\n  base_url:\n    enabled: false\n  mitm:\n    enabled: false\n")
		servers, err := buildServers(cfg, fakeClient{}, caDir, log)
		if err != nil {
			t.Fatal(err)
		}
		got := serverNames(servers)
		if len(got) != 1 {
			t.Fatalf("expected 1 server, got %v", got)
		}
		if _, ok := got["ingest"]; !ok {
			t.Errorf("expected ingest server, got %v", got)
		}
	})

	t.Run("no ingest when all cert-free surfaces disabled", func(t *testing.T) {
		cfg := loadCap(t, "capture:\n  browser:\n    enabled: false\n  hooks:\n    enabled: false\n  mcp:\n    enabled: false\n  mitm:\n    enabled: false\n")
		servers, err := buildServers(cfg, fakeClient{}, caDir, log)
		if err != nil {
			t.Fatal(err)
		}
		got := serverNames(servers)
		if _, ok := got["ingest"]; ok {
			t.Errorf("ingest server should not exist, got %v", got)
		}
		if _, ok := got["base_url"]; !ok {
			t.Errorf("base_url should still be present, got %v", got)
		}
	})

	t.Run("all disabled yields zero servers", func(t *testing.T) {
		cfg := loadCap(t, "capture:\n  browser:\n    enabled: false\n  hooks:\n    enabled: false\n  mcp:\n    enabled: false\n  base_url:\n    enabled: false\n  mitm:\n    enabled: false\n")
		servers, err := buildServers(cfg, fakeClient{}, caDir, log)
		if err != nil {
			t.Fatal(err)
		}
		if len(servers) != 0 {
			t.Errorf("expected zero servers, got %v", serverNames(servers))
		}
	})
}

// --- serveAll ----------------------------------------------------------------

// TestServeAllShutsDownOnSignal starts two real loopback servers and confirms a
// signal shuts both down cleanly (nil error).
func TestServeAllShutsDownOnSignal(t *testing.T) {
	servers := []*namedServer{
		{name: "a", srv: &http.Server{Addr: freeAddr(t), Handler: http.NewServeMux()}},
		{name: "b", srv: &http.Server{Addr: freeAddr(t), Handler: http.NewServeMux()}},
	}
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serveAll(servers, stop, time.Second, logger.Nop()) }()

	time.Sleep(150 * time.Millisecond)
	stop <- syscall.SIGTERM

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveAll returned %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveAll did not return after signal")
	}
}

// TestServeAllBindFailureTearsDown confirms that if one server fails to bind,
// serveAll returns its error and stops the rest.
func TestServeAllBindFailureTearsDown(t *testing.T) {
	// Occupy an address so the second server's bind fails.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	servers := []*namedServer{
		{name: "ok", srv: &http.Server{Addr: freeAddr(t), Handler: http.NewServeMux()}},
		{name: "clash", srv: &http.Server{Addr: occupied.Addr().String(), Handler: http.NewServeMux()}},
	}
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serveAll(servers, stop, time.Second, logger.Nop()) }()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "clash") {
			t.Fatalf("serveAll error = %v, want one mentioning \"clash\"", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveAll did not return on bind failure")
	}
}

// --- run (integration with a real S1 stub) -----------------------------------

// TestRunServesIngestAndShutsDown wires run() to a real S1 stub with only the
// cert-free ingest surface enabled, proves the endpoint returns a verdict for a
// browser-tagged request, then shuts down cleanly on SIGTERM.
func TestRunServesIngestAndShutsDown(t *testing.T) {
	dir := t.TempDir()
	ingest := freeAddr(t)
	block := "capture:\n" +
		"  ingest_listen: \"" + ingest + "\"\n" +
		"  base_url:\n    enabled: false\n" +
		"  mcp:\n    enabled: false\n" +
		"  mitm:\n    enabled: false\n"
	cfgPath := writeConfig(t, dir, freeAddr(t), block)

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
	go func() {
		done <- run(runArgs{
			cfgPath: cfgPath,
			caDir:   filepath.Join(dir, "ca"),
			logCfg:  logger.DefaultConfig(),
			stop:    stop,
			stderr:  os.Stderr,
		})
	}()

	// Wait for the ingest endpoint to accept.
	base := "http://" + ingest + "/v1/promptfence/check"
	waitForHTTP(t, ingest)

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"hello"}]}`
	req, _ := http.NewRequest("POST", base, strings.NewReader(body))
	req.Header.Set("X-PromptFence-Target", "openai")
	req.Header.Set("X-PromptFence-Source", string(model.SourceBrowser))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("ingest status = %d, want 200", resp.StatusCode)
	}

	// A disabled surface (mcp) must be refused even though it reached the port.
	req2, _ := http.NewRequest("POST", base, strings.NewReader(body))
	req2.Header.Set("X-PromptFence-Target", "openai")
	req2.Header.Set("X-PromptFence-Source", string(model.SourceMCP))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("post mcp: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Errorf("disabled mcp status = %d, want 403", resp2.StatusCode)
	}

	stop <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not return after signal")
	}
}

// TestRunNoSurfacesEnabled confirms run() errors when every surface is disabled.
func TestRunNoSurfacesEnabled(t *testing.T) {
	dir := t.TempDir()
	block := "capture:\n" +
		"  browser:\n    enabled: false\n" +
		"  hooks:\n    enabled: false\n" +
		"  mcp:\n    enabled: false\n" +
		"  base_url:\n    enabled: false\n" +
		"  mitm:\n    enabled: false\n"
	cfgPath := writeConfig(t, dir, freeAddr(t), block)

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
	err = run(runArgs{
		cfgPath: cfgPath,
		caDir:   filepath.Join(dir, "ca"),
		logCfg:  logger.DefaultConfig(),
		stop:    stop,
		stderr:  os.Stderr,
	})
	if err == nil || !strings.Contains(err.Error(), "no capture surfaces enabled") {
		t.Fatalf("run error = %v, want 'no capture surfaces enabled'", err)
	}
}

// TestDialS1StopsOnSignal confirms dialS1 returns errStopped when a signal
// arrives before S1 is reachable.
func TestDialS1StopsOnSignal(t *testing.T) {
	old := s1ConnectBudget
	s1ConnectBudget = 5 * time.Second
	defer func() { s1ConnectBudget = old }()

	dir := t.TempDir()
	cfgPath := writeConfig(t, dir, freeAddr(t), "")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		_, e := dialS1(cfg.Transport, logger.Nop(), stop)
		done <- e
	}()
	stop <- syscall.SIGTERM

	select {
	case e := <-done:
		if e != errStopped {
			t.Fatalf("dialS1 error = %v, want errStopped", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dialS1 did not stop on signal")
	}
}

// TestRunBadConfig confirms run() surfaces a config load error verbatim.
func TestRunBadConfig(t *testing.T) {
	err := run(runArgs{
		cfgPath: filepath.Join(t.TempDir(), "does-not-exist.yaml"),
		logCfg:  logger.DefaultConfig(),
		stop:    make(chan os.Signal, 1),
		stderr:  os.Stderr,
	})
	if err == nil {
		t.Fatal("expected error for missing config")
	}
}

// TestRunStopsBeforeS1 confirms run() exits cleanly (nil) when interrupted while
// still waiting for an S1 that never comes up.
func TestRunStopsBeforeS1(t *testing.T) {
	old := s1ConnectBudget
	s1ConnectBudget = 5 * time.Second
	defer func() { s1ConnectBudget = old }()

	dir := t.TempDir()
	cfgPath := writeConfig(t, dir, freeAddr(t), "") // no S1 started
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(runArgs{
			cfgPath: cfgPath,
			caDir:   filepath.Join(dir, "ca"),
			logCfg:  logger.DefaultConfig(),
			stop:    stop,
			stderr:  os.Stderr,
		})
	}()
	stop <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v, want nil (clean stop before S1)", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not return after signal")
	}
}

// TestDefaultCADir confirms the default resolves to a non-empty path.
func TestDefaultCADir(t *testing.T) {
	if defaultCADir() == "" {
		t.Fatal("defaultCADir returned empty path")
	}
}

// waitForHTTP blocks until an HTTP server accepts a TCP connection at addr.
func waitForHTTP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("server at %s did not start listening", addr)
}
