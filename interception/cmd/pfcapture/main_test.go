package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
		"    data_path: \"" + filepath.Join(dir, "pf-data") + "\"\n" +
		"    data_size: 1048576\n    status_path: \"" + filepath.Join(dir, "pf-status") + "\"\n" +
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
			allowed: []model.Source{model.SourceBrowser, model.SourceMCP},
			// Retired surface tags are never admitted, even with everything on.
			denied: []model.Source{model.Source("hook"), model.Source("ide"), model.Source("cli")},
		},
		{
			name:    "only browser",
			cap:     config.CaptureConfig{MCP: config.SurfaceConfig{Enabled: off()}},
			allowed: []model.Source{model.SourceBrowser},
			denied:  []model.Source{model.SourceMCP},
		},
		{
			name:    "only mcp",
			cap:     config.CaptureConfig{Browser: config.SurfaceConfig{Enabled: off()}},
			allowed: []model.Source{model.SourceMCP},
			denied:  []model.Source{model.SourceBrowser},
		},
		{
			name: "all cert-free off denies everything",
			cap: config.CaptureConfig{
				Browser: config.SurfaceConfig{Enabled: off()},
				MCP:     config.SurfaceConfig{Enabled: off()},
			},
			denied: []model.Source{model.SourceBrowser, model.SourceMCP},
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
		cfg := loadCap(t, "capture:\n  browser:\n    enabled: false\n  mcp:\n    enabled: false\n  mitm:\n    enabled: false\n")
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
		cfg := loadCap(t, "capture:\n  browser:\n    enabled: false\n  mcp:\n    enabled: false\n  base_url:\n    enabled: false\n  mitm:\n    enabled: false\n")
		servers, err := buildServers(cfg, fakeClient{}, caDir, log)
		if err != nil {
			t.Fatal(err)
		}
		if len(servers) != 0 {
			t.Errorf("expected zero servers, got %v", serverNames(servers))
		}
	})

	t.Run("mitm ca_dir overrides the -ca-dir default", func(t *testing.T) {
		// A per-surface capture.mitm.ca_dir must take precedence over the host's
		// caDir argument: the CA is minted under the override dir, not caDir.
		override := t.TempDir()
		hostCADir := t.TempDir() // fresh, so the shared caDir's earlier CA can't pollute
		cfg := loadCap(t, "capture:\n"+
			"  base_url:\n    enabled: false\n"+
			"  browser:\n    enabled: false\n"+
			"  mcp:\n    enabled: false\n"+
			"  mitm:\n    enabled: true\n    ca_dir: "+override+"\n")
		servers, err := buildServers(cfg, fakeClient{}, hostCADir, log)
		if err != nil {
			t.Fatalf("buildServers: %v", err)
		}
		if _, ok := serverNames(servers)["mitm"]; !ok {
			t.Fatalf("expected mitm server, got %v", serverNames(servers))
		}
		// ca.Load writes ca-cert.pem into the store it was handed. It must land
		// under the override dir and not under the host default caDir.
		if _, err := os.Stat(filepath.Join(override, "ca-cert.pem")); err != nil {
			t.Errorf("expected CA minted under override dir %q: %v", override, err)
		}
		if _, err := os.Stat(filepath.Join(hostCADir, "ca-cert.pem")); err == nil {
			t.Errorf("CA should not have been minted under host caDir %q", hostCADir)
		}
	})
}

// ingestHandler extracts the "ingest" server's http.Handler from buildServers
// output, failing the test if no ingest surface was built.
func ingestHandler(t *testing.T, servers []*namedServer) http.Handler {
	t.Helper()
	for _, s := range servers {
		if s.name == "ingest" {
			return s.srv.Handler
		}
	}
	t.Fatal("no ingest server built")
	return nil
}

// TestIngestRequiresSourceHeader is the composed-path regression for the review
// finding: a request reaching the multiplexed host's ingest handler WITHOUT an
// X-PromptFence-Source header must fail closed (400), never be silently
// attributed to a surface and evaluated. buildServers wires the handler with no
// DefaultSource, so a header-less request is refused while a valid explicit tag
// is accepted.
func TestIngestRequiresSourceHeader(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Load(writeConfig(t, dir, freeAddr(t),
		"capture:\n  base_url:\n    enabled: false\n  mitm:\n    enabled: false\n"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	servers, err := buildServers(cfg, fakeClient{}, t.TempDir(), logger.Nop())
	if err != nil {
		t.Fatalf("buildServers: %v", err)
	}
	srv := httptest.NewServer(ingestHandler(t, servers))
	defer srv.Close()

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}`

	t.Run("missing source header is refused", func(t *testing.T) {
		req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
		req.Header.Set("X-PromptFence-Target", "openai")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("header-less request status = %d, want 400 (fail-closed)", resp.StatusCode)
		}
	})

	t.Run("valid browser source is accepted", func(t *testing.T) {
		req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
		req.Header.Set("X-PromptFence-Target", "openai")
		req.Header.Set("X-PromptFence-Source", string(model.SourceBrowser))
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("browser request status = %d, want 200", resp.StatusCode)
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

// TestServeAllConnectionCap proves the B5 fix: serveAll wires the per-surface
// connection cap into the listener, so with maxConns==1 a second concurrent
// connection is starved (not accepted) until the first releases its slot.
func TestServeAllConnectionCap(t *testing.T) {
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release // hold the single slot until the test releases it
		w.WriteHeader(http.StatusOK)
	})
	addr := freeAddr(t)
	servers := []*namedServer{{name: "capped", maxConns: 1, srv: &http.Server{Addr: addr, Handler: handler}}}
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serveAll(servers, stop, time.Second, logger.Nop()) }()
	defer func() {
		close(release)
		stop <- syscall.SIGTERM
		<-done
	}()

	waitForHTTP(t, addr)
	req := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")

	// conn1 occupies the one and only slot (its handler blocks on release).
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	if _, err := c1.Write(req); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first request never reached the handler")
	}

	// conn2 connects at the TCP layer but the capped listener must not accept it
	// while the slot is held, so no response arrives.
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write(req); err != nil {
		t.Fatalf("write c2: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c2.Read(buf); err == nil {
		t.Fatal("expected second connection to be starved while the cap is held")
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
	s1, err := transport.Serve(cfg.Transport, cfg.Gateway.MaxBodyBytes, engine.NewStub())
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
		"  mcp:\n    enabled: false\n" +
		"  base_url:\n    enabled: false\n" +
		"  mitm:\n    enabled: false\n"
	cfgPath := writeConfig(t, dir, freeAddr(t), block)

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := transport.Serve(cfg.Transport, cfg.Gateway.MaxBodyBytes, engine.NewStub())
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

// TestDefaultCADirFallback forces os.UserConfigDir to fail (no XDG_CONFIG_HOME
// and no HOME) and confirms defaultCADir falls back to a relative path rather
// than returning empty.
func TestDefaultCADirFallback(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	got := defaultCADir()
	want := filepath.Join(".", "promptfence", "ca")
	if got != want {
		t.Errorf("defaultCADir() = %q, want fallback %q", got, want)
	}
}

// --- pfmain (entry point) ----------------------------------------------------

// TestPfmainPrintCA confirms -print-ca prints the CA path to stdout and exits 0
// without binding any socket or requiring an S1.
func TestPfmainPrintCA(t *testing.T) {
	caDir := t.TempDir()
	var out, errOut bytes.Buffer
	code := pfmain([]string{"-print-ca", "-ca-dir", caDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("pfmain(-print-ca) = %d, want 0; stderr=%q", code, errOut.String())
	}
	got := strings.TrimSpace(out.String())
	if !strings.HasPrefix(got, caDir) || !strings.HasSuffix(got, "ca-cert.pem") {
		t.Errorf("printed CA path = %q, want under %q ending in ca-cert.pem", got, caDir)
	}
}

// TestPfmainFlagParseError confirms an unknown flag yields exit code 2.
func TestPfmainFlagParseError(t *testing.T) {
	code := pfmain([]string{"-nope"}, io.Discard, io.Discard)
	if code != 2 {
		t.Errorf("pfmain(bad flag) = %d, want 2", code)
	}
}

// TestPfmainRunError confirms a config load failure yields exit code 1 and an
// error line on stderr.
func TestPfmainRunError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.yaml")
	var errOut bytes.Buffer
	code := pfmain([]string{"-config", missing}, io.Discard, &errOut)
	if code != 1 {
		t.Fatalf("pfmain(missing config) = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "pfcapture:") {
		t.Errorf("stderr = %q, want a pfcapture: error line", errOut.String())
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
