package gateway_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/transport"
)

// TestEndToEndLocalTransport exercises the whole S0 stack: client -> gateway ->
// local transport (Unix socket) -> S1 server -> engine -> verdict -> enforce ->
// upstream. It proves REDACT scrubs the wire and BLOCK never reaches upstream,
// across a real serialization boundary.
func TestEndToEndLocalTransport(t *testing.T) {
	// Fake upstream records what actually crossed the wire.
	var lastBody string
	var hit bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		b, _ := io.ReadAll(r.Body)
		lastBody = string(b)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	// Real S1 server hosting the engine, over a Unix socket.
	sock := filepath.Join(t.TempDir(), "s1.sock")
	srv, err := transport.Listen("unix", sock, engine.NewStub(), transport.ServerOptions{MaxFrameBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()

	// Real client via the config factory (local mode).
	cfg := config.Config{Transport: config.TransportConfig{
		Mode: config.ModeLocal,
		Local: config.EndpointConfig{
			Address: "unix://" + sock, MaxFrameBytes: 1 << 20, PoolSize: 4,
			DialTimeoutMS: 1000, CallTimeoutMS: 2000, Retry: config.RetryConfig{MaxAttempts: 2, BackoffMS: 10},
		},
	}}
	v, err := transport.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v.(io.Closer).Close()

	gw, err := gateway.New(config.GatewayConfig{Upstream: upstream.URL, MaxBodyBytes: 1 << 20}, v)
	if err != nil {
		t.Fatal(err)
	}

	send := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
		rr := httptest.NewRecorder()
		gw.ServeHTTP(rr, req)
		return rr
	}

	// ALLOW
	hit = false
	if rr := send(`{"messages":[{"role":"user","content":"hello"}]}`); rr.Code != http.StatusOK || !hit {
		t.Fatalf("allow: code=%d hit=%v", rr.Code, hit)
	}

	// REDACT: the secret must be scrubbed before reaching upstream.
	hit = false
	rr := send(`{"messages":[{"role":"user","content":"key sk-ABCDEFGHIJKLMNOPQRSTUV"}]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("redact: code=%d", rr.Code)
	}
	if strings.Contains(lastBody, "sk-ABCDEFGHIJKLMNOPQRSTUV") {
		t.Errorf("secret leaked across transport: %q", lastBody)
	}
	if !strings.Contains(lastBody, "REDACTED") {
		t.Errorf("expected redaction marker, got %q", lastBody)
	}

	// BLOCK: upstream must not be contacted.
	hit = false
	if rr := send(`{"messages":[{"role":"user","content":"CONFIDENTIAL"}]}`); rr.Code != http.StatusForbidden || hit {
		t.Fatalf("block: code=%d hit=%v", rr.Code, hit)
	}
}
