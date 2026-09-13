package transport

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

func TestGRPCEndToEndUnix(t *testing.T) {
	cfg := config.GRPCConfig{
		Address:       "unix://" + filepath.Join(t.TempDir(), "s1.sock"),
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
	srv, err := serveGRPC(cfg, 0, fakeEval{})
	if err != nil {
		t.Fatalf("serveGRPC: %v", err)
	}
	defer srv.Close()

	cli, err := newGRPCClient(cfg)
	if err != nil {
		t.Fatalf("newGRPCClient: %v", err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")})
	if err != nil || v.Action != model.ActionRedact {
		t.Fatalf("redact: %+v err=%v", v, err)
	}
}

func TestGRPCTLSRoundTrip(t *testing.T) {
	cert, key := writeSelfSigned(t)
	// serveGRPC listens on the configured address; use a fixed loopback port.
	cfg := config.GRPCConfig{
		Address:       "tcp://127.0.0.1:18443",
		AuthTokenEnv:  "",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
		TLS: config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert, CertFile: cert, KeyFile: key},
	}
	srv, err := serveGRPC(cfg, 0, fakeEval{})
	if err != nil {
		t.Fatalf("serveGRPC tls: %v", err)
	}
	defer srv.Close()

	cli, err := newGRPCClient(cfg)
	if err != nil {
		t.Fatalf("newGRPCClient tls: %v", err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || v.Action != model.ActionAllow {
		t.Fatalf("tls allow: %+v err=%v", v, err)
	}
}

// TestGRPCmTLSRoundTrip proves that when the server is configured with a client
// CA (mTLS), a client that presents a cert trusted by that CA is accepted.
func TestGRPCmTLSRoundTrip(t *testing.T) {
	cert, key := writeSelfSigned(t)
	cfg := config.GRPCConfig{
		Address:       "tcp://127.0.0.1:18444",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
		// CAFile set on the server → RequireAndVerifyClientCert; the client
		// presents cert/key which chains to that same CA.
		TLS: config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert, CertFile: cert, KeyFile: key},
	}
	srv, err := serveGRPC(cfg, 0, fakeEval{})
	if err != nil {
		t.Fatalf("serveGRPC mtls: %v", err)
	}
	defer srv.Close()

	cli, err := newGRPCClient(cfg)
	if err != nil {
		t.Fatalf("newGRPCClient mtls: %v", err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || v.Action != model.ActionAllow {
		t.Fatalf("mtls allow: %+v err=%v", v, err)
	}
}

// TestGRPCmTLSNoClientCertRejected proves that an mTLS server rejects a client
// that presents NO client cert: the handshake fails, so either the dial or the
// Evaluate call errors — never a spurious verdict.
func TestGRPCmTLSNoClientCertRejected(t *testing.T) {
	cert, key := writeSelfSigned(t)
	srvCfg := config.GRPCConfig{
		Address:       "tcp://127.0.0.1:18445",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
		TLS: config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert, CertFile: cert, KeyFile: key},
	}
	srv, err := serveGRPC(srvCfg, 0, fakeEval{})
	if err != nil {
		t.Fatalf("serveGRPC mtls: %v", err)
	}
	defer srv.Close()

	// Client trusts the server (CAFile) but presents NO client cert.
	cliCfg := srvCfg
	cliCfg.TLS = config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert}
	cli, err := newGRPCClient(cliCfg)
	if err != nil {
		return // handshake rejected at dial time — acceptable fail-closed outcome
	}
	defer cli.Close()
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hi")}); err == nil {
		t.Fatal("expected mTLS rejection when client presents no client cert")
	}
}

// TestGRPCmTLSUntrustedClientCertRejected proves that an mTLS server rejects a
// client whose cert is not signed by the server's client CA.
func TestGRPCmTLSUntrustedClientCertRejected(t *testing.T) {
	cert, key := writeSelfSigned(t)
	uCert, uKey := writeUntrustedCert(t)
	srvCfg := config.GRPCConfig{
		Address:       "tcp://127.0.0.1:18446",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
		TLS: config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert, CertFile: cert, KeyFile: key},
	}
	srv, err := serveGRPC(srvCfg, 0, fakeEval{})
	if err != nil {
		t.Fatalf("serveGRPC mtls: %v", err)
	}
	defer srv.Close()

	cliCfg := srvCfg
	cliCfg.TLS = config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert, CertFile: uCert, KeyFile: uKey}
	cli, err := newGRPCClient(cliCfg)
	if err != nil {
		return // handshake rejected at dial time — acceptable fail-closed outcome
	}
	defer cli.Close()
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hi")}); err == nil {
		t.Fatal("expected mTLS rejection when client presents an untrusted cert")
	}
}

func TestGRPCAuthTokenRejected(t *testing.T) {
	t.Setenv("PF_TOK", "right-token")
	cfg := config.GRPCConfig{
		Address:       "unix://" + filepath.Join(t.TempDir(), "s1.sock"),
		AuthTokenEnv:  "PF_TOK",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
	srv, err := serveGRPC(cfg, 0, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Client sends the WRONG token by pointing at a different env var value.
	getenvOrig := getenv
	getenv = func(string) string { return "wrong-token" }
	defer func() { getenv = getenvOrig }()

	cli, err := newGRPCClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hi")}); err == nil {
		t.Fatal("expected unauthenticated error")
	}
}
