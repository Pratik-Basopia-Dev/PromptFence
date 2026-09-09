package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/wire"
)

const tMax = 1 << 20

// --- helpers -------------------------------------------------------------

func unixAddr(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "s.sock")
}

func startServer(t *testing.T, network, address string, v Verdicter, opts ServerOptions) *Server {
	t.Helper()
	srv, err := Listen(network, address, v, opts)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func newTestClient(network, address string, tlsConf *tls.Config, token string) *Client {
	return &Client{
		network:      network,
		address:      address,
		tlsConf:      tlsConf,
		token:        token,
		dialTimeout:  2 * time.Second,
		callTimeout:  2 * time.Second,
		keepalive:    30 * time.Second,
		maxFrame:     tMax,
		maxAttempts:  2,
		retryBackoff: 5 * time.Millisecond,
		pool:         make(chan *conn, 4),
	}
}

// irWithText builds a request whose single prompt span covers text.
func irWithText(text string) model.InterceptRequest {
	body := []byte(`{"messages":[{"role":"user","content":"` + text + `"}]}`)
	start := strings.Index(string(body), text)
	return model.InterceptRequest{
		ID:          "t",
		Target:      model.TargetOpenAI,
		Body:        body,
		PromptSpans: []model.Span{{Offset: start, Len: len(text)}},
	}
}

type allowVerdicter struct{}

func (allowVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionAllow}, nil
}

type slowVerdicter struct{ d time.Duration }

func (s slowVerdicter) Evaluate(ctx context.Context, _ model.InterceptRequest) (model.Verdict, error) {
	select {
	case <-time.After(s.d):
		return model.Verdict{Action: model.ActionAllow}, nil
	case <-ctx.Done():
		return model.Verdict{}, ctx.Err()
	}
}

// genCert builds a self-signed ECDSA certificate valid for localhost/127.0.0.1,
// usable simultaneously as a server cert and (being a CA) as its own trust root.
func genCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return cert, pool
}

// writeTLSFiles writes a self-signed cert/key/CA (all the same self-signed cert)
// to temp files and returns their paths, for exercising file-based TLS config.
func writeTLSFiles(t *testing.T) (certPath, keyPath, caPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	caPath = filepath.Join(dir, "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	for _, f := range []struct {
		p string
		b []byte
	}{{certPath, certPEM}, {keyPath, keyPEM}, {caPath, certPEM}} {
		if err := os.WriteFile(f.p, f.b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath, caPath
}

func TestClientTLSConfig(t *testing.T) {
	cert, key, ca := writeTLSFiles(t)

	conf, err := clientTLS(config.TLSConfig{Enabled: true, CAFile: ca, CertFile: cert, KeyFile: key, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("clientTLS: %v", err)
	}
	if conf.RootCAs == nil || len(conf.Certificates) != 1 || conf.MinVersion != tls.VersionTLS12 {
		t.Errorf("tls config incomplete: %+v", conf)
	}

	if _, err := clientTLS(config.TLSConfig{Enabled: true, CAFile: "/nonexistent"}); err == nil {
		t.Error("missing CA file should error")
	}
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badCA, []byte("not a pem"), 0o600)
	if _, err := clientTLS(config.TLSConfig{Enabled: true, CAFile: badCA}); err == nil {
		t.Error("CA file without certs should error")
	}
	if _, err := clientTLS(config.TLSConfig{Enabled: true, CertFile: "/nonexistent", KeyFile: "/nonexistent"}); err == nil {
		t.Error("missing keypair should error")
	}
}

// --- factory -------------------------------------------------------------

func TestNewInprocess(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: config.ModeInprocess}}
	v, err := New(cfg, engine.NewStub())
	if err != nil || v == nil {
		t.Fatalf("v=%v err=%v", v, err)
	}
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("expected error for nil engine in inprocess mode")
	}
}

func TestNewUnknownMode(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: "carrier-pigeon"}}
	if _, err := New(cfg, engine.NewStub()); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestNewRemoteRequiresTLS(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{
		Mode: config.ModeRemote,
		Remote: config.EndpointConfig{
			Address: "tcp://127.0.0.1:9", MaxFrameBytes: tMax, PoolSize: 1,
			Retry: config.RetryConfig{MaxAttempts: 1},
		},
	}}
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("expected error: remote mode requires TLS")
	}
}

func TestNewClientTLSAndAuth(t *testing.T) {
	cert, key, ca := writeTLSFiles(t)
	t.Setenv("PF_TOKEN_TEST", "tok")
	e := config.EndpointConfig{
		Address: "tcp://127.0.0.1:9", MaxFrameBytes: tMax, PoolSize: 2,
		DialTimeoutMS: 1000, CallTimeoutMS: 1000, KeepaliveMS: 1000,
		Retry:        config.RetryConfig{MaxAttempts: 1, BackoffMS: 1},
		AuthTokenEnv: "PF_TOKEN_TEST",
		TLS:          config.TLSConfig{Enabled: true, CAFile: ca, CertFile: cert, KeyFile: key, ServerName: "localhost"},
	}
	c, err := newClient(e, true)
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	if c.token != "tok" || c.tlsConf == nil {
		t.Errorf("token=%q tls=%v", c.token, c.tlsConf != nil)
	}
	_ = c.Close()

	if _, err := newClient(config.EndpointConfig{Address: "bogus://x", MaxFrameBytes: tMax, PoolSize: 1, Retry: config.RetryConfig{MaxAttempts: 1}}, false); err == nil {
		t.Error("bad address should error")
	}
	if _, err := newClient(config.EndpointConfig{Address: "tcp://127.0.0.1:9", MaxFrameBytes: tMax, PoolSize: 1, Retry: config.RetryConfig{MaxAttempts: 1}, TLS: config.TLSConfig{Enabled: true, CAFile: "/nonexistent"}}, false); err == nil {
		t.Error("bad CA should error")
	}
}

func TestServerWithLogger(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{
		MaxFrameBytes: tMax,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	c := newTestClient("unix", addr, nil, "")
	defer c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err != nil {
		t.Fatalf("evaluate: %v", err)
	}
}

func TestNewLocalBuildsClient(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{
		Mode: config.ModeLocal,
		Local: config.EndpointConfig{
			Address: "unix:///tmp/x.sock", MaxFrameBytes: tMax, PoolSize: 2,
			DialTimeoutMS: 1000, CallTimeoutMS: 1000, Retry: config.RetryConfig{MaxAttempts: 1},
		},
	}}
	v, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c, ok := v.(*Client); !ok {
		t.Fatalf("expected *Client, got %T", v)
	} else {
		_ = c.Close()
	}
}

// --- round trips ---------------------------------------------------------

func TestLocalUnixRoundTrip(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	defer c.Close()

	// ALLOW
	v, err := c.Evaluate(context.Background(), irWithText("hello world"))
	if err != nil || v.Action != model.ActionAllow {
		t.Fatalf("allow: v=%+v err=%v", v, err)
	}
	// REDACT (stub matches sk-... secret)
	v, err = c.Evaluate(context.Background(), irWithText("key sk-ABCDEFGHIJKLMNOPQRSTUV"))
	if err != nil {
		t.Fatalf("redact: %v", err)
	}
	if v.Action != model.ActionRedact || len(v.Redactions) != 1 {
		t.Fatalf("redact verdict = %+v", v)
	}
	// BLOCK
	v, err = c.Evaluate(context.Background(), irWithText("this is CONFIDENTIAL"))
	if err != nil || v.Action != model.ActionBlock {
		t.Fatalf("block: v=%+v err=%v", v, err)
	}
}

func TestTCPTLSRoundTrip(t *testing.T) {
	cert, pool := genCert(t)
	srv := startServer(t, "tcp", "127.0.0.1:0", engine.NewStub(), ServerOptions{
		MaxFrameBytes: tMax,
		TLSConfig:     &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	})
	c := newTestClient("tcp", srv.Addr().String(),
		&tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}, "")
	defer c.Close()

	v, err := c.Evaluate(context.Background(), irWithText("hi"))
	if err != nil || v.Action != model.ActionAllow {
		t.Fatalf("v=%+v err=%v", v, err)
	}
}

func TestMutualTLS(t *testing.T) {
	cert, pool := genCert(t)
	srv := startServer(t, "tcp", "127.0.0.1:0", engine.NewStub(), ServerOptions{
		MaxFrameBytes: tMax,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS12,
		},
	})
	addr := srv.Addr().String()

	// With client cert: succeeds.
	ok := newTestClient("tcp", addr, &tls.Config{
		RootCAs: pool, ServerName: "localhost", Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	}, "")
	defer ok.Close()
	if _, err := ok.Evaluate(context.Background(), irWithText("hi")); err != nil {
		t.Fatalf("mTLS with cert should succeed: %v", err)
	}

	// Without client cert: server rejects at handshake.
	bad := newTestClient("tcp", addr, &tls.Config{
		RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12,
	}, "")
	defer bad.Close()
	if _, err := bad.Evaluate(context.Background(), irWithText("hi")); err == nil {
		t.Fatal("mTLS without client cert should fail")
	}
}

// --- auth ----------------------------------------------------------------

func TestAuthTokenRequired(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax, Token: "sekret"})

	good := newTestClient("unix", addr, nil, "sekret")
	defer good.Close()
	if _, err := good.Evaluate(context.Background(), irWithText("hi")); err != nil {
		t.Fatalf("correct token should succeed: %v", err)
	}

	bad := newTestClient("unix", addr, nil, "wrong")
	defer bad.Close()
	_, err := bad.Evaluate(context.Background(), irWithText("hi"))
	if err == nil || !errors.Is(err, wire.ErrUnauthorized) {
		t.Fatalf("wrong token should fail with ErrUnauthorized, got %v", err)
	}
}

// --- resource / security bounds -----------------------------------------

func TestServerRejectsOversizeFrame(t *testing.T) {
	addr := unixAddr(t)
	// Server accepts only tiny frames; client will send a larger request.
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: 32})
	c := newTestClient("unix", addr, nil, "")
	defer c.Close()
	// Body well over 32 bytes.
	ir := irWithText(strings.Repeat("A", 200))
	if _, err := c.Evaluate(context.Background(), ir); err == nil {
		t.Fatal("expected failure sending oversize frame to server")
	}
}

func TestServerRejectsOOBSpans(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	defer c.Close()
	ir := model.InterceptRequest{
		ID:          "x",
		Body:        []byte("small"),
		PromptSpans: []model.Span{{Offset: 100, Len: 50}}, // out of bounds
	}
	_, err := c.Evaluate(context.Background(), ir)
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected server rejection of OOB spans, got %v", err)
	}
}

func TestServerClosesOnGarbage(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	nc, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	// Send bytes that are not a valid Hello frame.
	_, _ = nc.Write([]byte("garbage not a frame at all"))
	_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	// Server should close the connection (read returns EOF or error), not hang.
	if _, err := nc.Read(buf); err == nil {
		t.Fatal("expected server to close connection on garbage input")
	}
}

// --- timeout / cancellation ---------------------------------------------

func TestCallTimeout(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, slowVerdicter{d: time.Second}, ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	c.callTimeout = 100 * time.Millisecond
	c.maxAttempts = 1
	defer c.Close()

	start := time.Now()
	_, err := c.Evaluate(context.Background(), irWithText("hi"))
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > 800*time.Millisecond {
		t.Fatalf("timeout too slow: %v", elapsed)
	}
}

func TestContextCancel(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, slowVerdicter{d: 2 * time.Second}, ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	c.maxAttempts = 1
	defer c.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()

	start := time.Now()
	_, err := c.Evaluate(ctx, irWithText("hi"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 800*time.Millisecond {
		t.Fatalf("cancellation too slow: %v", elapsed)
	}
}

// --- lifecycle -----------------------------------------------------------

func TestClientClosed(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	_ = c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err == nil {
		t.Fatal("expected error after Close")
	}
	// Double close is safe.
	if err := c.Close(); err != nil {
		t.Fatalf("double close: %v", err)
	}
}

func TestDialFailureFailsClosed(t *testing.T) {
	// Nothing listening on this socket path.
	c := newTestClient("unix", filepath.Join(t.TempDir(), "absent.sock"), nil, "")
	c.dialTimeout = 200 * time.Millisecond
	defer c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err == nil {
		t.Fatal("expected dial failure error")
	}
}

func TestServerDoubleClose(t *testing.T) {
	srv, err := Listen("unix", unixAddr(t), engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	if err := srv.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := srv.Close(); err != nil { // must not panic on second close
		t.Fatalf("second close: %v", err)
	}
}

func TestGracefulShutdownUnblocksIdleConn(t *testing.T) {
	addr := unixAddr(t)
	srv, err := Listen("unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax, IdleTimeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()

	c := newTestClient("unix", addr, nil, "")
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err != nil {
		t.Fatal(err)
	}
	// The server now holds an idle connection parked in ReadFrame with a 1h
	// deadline. Close must interrupt it and return promptly, not wait an hour.
	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung on an idle connection")
	}
	_ = c.Close()
}

func TestListenNilVerdicter(t *testing.T) {
	if _, err := Listen("unix", unixAddr(t), nil, ServerOptions{}); err == nil {
		t.Fatal("expected error for nil verdicter")
	}
}

func TestUnixSocketPermissions(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	fi, err := os.Stat(addr)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("socket perm = %o, want 600", perm)
	}
}

// --- concurrency (run with -race) ---------------------------------------

func TestConcurrentEvaluate(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	defer c.Close()

	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := c.Evaluate(context.Background(), irWithText("hello")); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent evaluate error: %v", err)
	}
}
