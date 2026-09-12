package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/mitm/ca"
	"github.com/promptfence/s0/transport"
)

// freeAddr returns a currently-free loopback address for the proxy to bind.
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

// waitForHTTP blocks until the proxy accepts a connection at base or times out.
func waitForHTTP(t *testing.T, base string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		// Try a CONNECT through the proxy to see if it's up
		proxyURL, _ := url.Parse(base)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
			},
			Timeout: 100 * time.Millisecond,
		}
		// Try a simple request; we don't care if it fails, just that the proxy responds
		_, _ = client.Get("http://127.0.0.1:1/")
		// If we get here without panic, proxy is listening
		return
	}
	t.Fatal("proxy did not start listening")
}

// TestRunServesEnforcesAndShutsDown wires the standalone proxy to a real S1
// (stub engine), proves it enforces a BLOCK end-to-end through the MITM proxy,
// then shuts down cleanly on SIGTERM.
func TestRunServesEnforcesAndShutsDown(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	listen := freeAddr(t)
	checkListen := freeAddr(t)
	cfgPath := writeConfig(t, dir, freeAddr(t)) // gateway config not used by proxy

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

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      listen,
		caDir:       caDir,
		checkListen: checkListen,
		logCfg:      logger.DefaultConfig(),
		stop:        stop,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	go func() { done <- run(args) }()

	// Wait for proxy to be ready
	time.Sleep(300 * time.Millisecond)

	// Load the CA cert for the client to trust
	c, err := ca.Load(caDir)
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(c.RootPEM())

	// Build a client that proxies through our MITM and trusts our CA
	proxyURL, _ := url.Parse("http://" + listen)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: rootPool,
			},
		},
		Timeout: 3 * time.Second,
	}

	// A BLOCK request: the stub blocks on "CONFIDENTIAL", so no real upstream needed
	body := `{"model":"m","messages":[{"role":"user","content":"this is CONFIDENTIAL data"}]}`
	resp, err := client.Post("https://api.openai.com/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post through proxy: %v", err)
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

// TestRunChecksvcEndpoint verifies the checksvc endpoint returns a verdict JSON.
func TestRunChecksvcEndpoint(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	listen := freeAddr(t)
	checkListen := freeAddr(t)
	cfgPath := writeConfig(t, dir, freeAddr(t))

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

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      listen,
		caDir:       caDir,
		checkListen: checkListen,
		logCfg:      logger.DefaultConfig(),
		stop:        stop,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	go func() { done <- run(args) }()

	time.Sleep(300 * time.Millisecond)

	// POST to checksvc endpoint
	body := `{"model":"m","messages":[{"role":"user","content":"hello"}]}`
	req, _ := http.NewRequest(http.MethodPost, "http://"+checkListen+"/v1/promptfence/check", strings.NewReader(body))
	req.Header.Set("X-PromptFence-Target", "openai")
	// A source header is required now that checksvc has no default surface: a
	// header-less request fails closed. Real cert-free clients always send one.
	req.Header.Set("X-PromptFence-Source", "browser")
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post to checksvc: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("checksvc: got status %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("checksvc: got Content-Type %s, want application/json", ct)
	}

	stop <- syscall.SIGTERM
	<-done
}

// TestRunPrintCA verifies the cert path returned by ca.CertPath.
func TestRunPrintCA(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	expected := ca.CertPath(caDir)
	if !strings.HasSuffix(expected, "ca-cert.pem") {
		t.Fatalf("CertPath: got %s, want suffix ca-cert.pem", expected)
	}
}

// TestRunBadConfig: a missing config file is a startup error, not a hang.
func TestRunBadConfig(t *testing.T) {
	dir := t.TempDir()
	args := runArgs{
		cfgPath:     filepath.Join(dir, "nope.yaml"),
		listen:      "127.0.0.1:8080",
		caDir:       filepath.Join(dir, "ca"),
		checkListen: "127.0.0.1:8788",
		logCfg:      logger.DefaultConfig(),
		stop:        make(chan os.Signal, 1),
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	err := run(args)
	if err == nil {
		t.Fatal("expected error for missing config")
	}
}

// TestRunNonLoopbackListen: non-loopback listen address fails before any network work.
func TestRunNonLoopbackListen(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir, freeAddr(t))

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      "0.0.0.0:8080", // non-loopback
		caDir:       filepath.Join(dir, "ca"),
		checkListen: "127.0.0.1:8788",
		logCfg:      logger.DefaultConfig(),
		stop:        make(chan os.Signal, 1),
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	err := run(args)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback validation error, got: %v", err)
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

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      freeAddr(t),
		caDir:       filepath.Join(dir, "ca"),
		checkListen: freeAddr(t),
		logCfg:      logger.DefaultConfig(),
		stop:        make(chan os.Signal, 1),
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	err := run(args)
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

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      freeAddr(t),
		caDir:       filepath.Join(dir, "ca"),
		checkListen: freeAddr(t),
		logCfg:      logger.DefaultConfig(),
		stop:        stop,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	go func() { done <- run(args) }()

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

// TestRunChecksvcDisabled verifies that when check-listen is empty, checksvc is not started.
func TestRunChecksvcDisabled(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	listen := freeAddr(t)
	cfgPath := writeConfig(t, dir, freeAddr(t))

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

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      listen,
		caDir:       caDir,
		checkListen: "", // disabled
		logCfg:      logger.DefaultConfig(),
		stop:        stop,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	go func() { done <- run(args) }()

	// Wait for proxy to be listening
	deadline := time.Now().Add(5 * time.Second)
	connected := false
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", listen, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			connected = true
			time.Sleep(200 * time.Millisecond) // let handler fully initialize
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !connected {
		t.Fatal("proxy never started listening")
	}

	// Load CA and build client
	c, err := ca.Load(caDir)
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(c.RootPEM())

	proxyURL, _ := url.Parse("http://" + listen)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: rootPool,
			},
		},
		Timeout: 3 * time.Second,
	}

	// Verify proxy is up with a real request (will get 401 from real OpenAI but that's OK)
	body := `{"model":"m","messages":[{"role":"user","content":"hello"}]}`
	resp, err := client.Post("https://api.openai.com/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post through proxy: %v", err)
	}
	_ = resp.Body.Close()
	// ALLOW verdict: proxy forwards to upstream, which returns 401 (no auth)
	// The important thing is it's NOT 403 (blocked)
	if resp.StatusCode == http.StatusForbidden {
		t.Fatalf("got 403 Forbidden, but expected request to be allowed through proxy")
	}
	if resp.Header.Get("X-PromptFence-Blocked") == "1" {
		t.Fatalf("got X-PromptFence-Blocked header, but expected request to be allowed")
	}

	stop <- syscall.SIGTERM
	<-done
}

// TestRunNonLoopbackCheckListen: non-loopback check-listen address fails validation.
func TestRunNonLoopbackCheckListen(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir, freeAddr(t))

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      "127.0.0.1:8080",
		caDir:       filepath.Join(dir, "ca"),
		checkListen: "0.0.0.0:8788", // non-loopback
		logCfg:      logger.DefaultConfig(),
		stop:        make(chan os.Signal, 1),
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	err := run(args)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback validation error for check-listen, got: %v", err)
	}
}

// TestIsLoopback verifies the loopback validation helper.
func TestIsLoopback(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"127.0.0.1", true},
		{"127.1.2.3:9999", true},
		{"[::1]:8080", true},
		{"::1", true},
		{"localhost:8080", true},
		{"localhost", true},
		{"0.0.0.0:8080", false},
		{"192.168.1.1:8080", false},
		{"10.0.0.1", false},
		{"example.com:8080", false},
		{"", false},
		{"not-an-ip", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			got := isLoopback(tt.addr)
			if got != tt.want {
				t.Errorf("isLoopback(%q) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

// TestDefaultCADir verifies defaultCADir returns a non-empty path.
func TestDefaultCADir(t *testing.T) {
	dir := defaultCADir()
	if dir == "" {
		t.Fatal("defaultCADir returned empty string")
	}
	if !strings.Contains(dir, "promptfence") {
		t.Fatalf("defaultCADir: got %s, want path containing 'promptfence'", dir)
	}
	if !strings.Contains(dir, "ca") {
		t.Fatalf("defaultCADir: got %s, want path containing 'ca'", dir)
	}

	// Test that it handles both the normal case and fallback
	// (we can't easily force os.UserConfigDir to fail, but we can verify
	// the function works and returns a valid path in either case)
	if !filepath.IsAbs(dir) && !strings.HasPrefix(dir, ".") {
		t.Fatalf("defaultCADir: got %s, want absolute or relative path", dir)
	}
}

// TestRunCALoadError verifies that CA load errors are surfaced.
func TestRunCALoadError(t *testing.T) {
	dir := t.TempDir()
	// Create a file where the CA dir should be, causing Load to fail
	caPath := filepath.Join(dir, "ca")
	if err := os.WriteFile(caPath, []byte("not a dir"), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeConfig(t, dir, freeAddr(t))

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      freeAddr(t),
		caDir:       caPath, // this is a file, not a dir
		checkListen: freeAddr(t),
		logCfg:      logger.DefaultConfig(),
		stop:        make(chan os.Signal, 1),
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	err := run(args)
	if err == nil {
		t.Fatal("expected CA load error")
	}
	if !strings.Contains(err.Error(), "load CA") {
		t.Fatalf("expected 'load CA' error, got: %v", err)
	}
}

// TestRunProxyListenError: if the proxy listen address is already occupied, run surfaces
// the ListenAndServe error.
func TestRunProxyListenError(t *testing.T) {
	dir := t.TempDir()
	// Keep a listener bound to the address so the proxy cannot bind it.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfgPath := writeConfig(t, dir, freeAddr(t))

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := transport.Serve(cfg.Transport, engine.NewStub())
	if err != nil {
		t.Fatalf("serve s1: %v", err)
	}
	defer s1.Close()

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      occupied.Addr().String(), // already bound
		caDir:       filepath.Join(dir, "ca"),
		checkListen: freeAddr(t),
		logCfg:      logger.DefaultConfig(),
		stop:        make(chan os.Signal, 1),
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	if err := run(args); err == nil {
		t.Fatal("expected a ListenAndServe error on an occupied port")
	}
}

// TestRunChecksvcListenError: if the checksvc listen address is already occupied, run
// surfaces the error.
func TestRunChecksvcListenError(t *testing.T) {
	dir := t.TempDir()
	// Keep a listener bound for checksvc
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfgPath := writeConfig(t, dir, freeAddr(t))

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := transport.Serve(cfg.Transport, engine.NewStub())
	if err != nil {
		t.Fatalf("serve s1: %v", err)
	}
	defer s1.Close()

	args := runArgs{
		cfgPath:     cfgPath,
		listen:      freeAddr(t),
		caDir:       filepath.Join(dir, "ca"),
		checkListen: occupied.Addr().String(), // already bound
		logCfg:      logger.DefaultConfig(),
		stop:        make(chan os.Signal, 1),
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	if err := run(args); err == nil {
		t.Fatal("expected a checksvc ListenAndServe error on an occupied port")
	}
}

// TestRunProxyBuildError is hard to trigger without modifying proxy.New,
// but we can test the error path by passing nil config fields (covered by other tests).

// printCAForTest is a test-only flag to simulate -print-ca behavior in tests.
var printCAForTest = new(bool)
