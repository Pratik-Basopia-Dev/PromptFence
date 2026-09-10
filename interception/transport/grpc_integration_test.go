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
	srv, err := serveGRPC(cfg, fakeEval{})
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
	addr := "tcp://127.0.0.1:0" // :0 → OS-assigned; server rewrites; see note
	_ = addr
	// Use an explicit loopback port via listener pre-bind is out of scope here;
	// serveGRPC listens on the configured address. Use a fixed high port.
	cfg := config.GRPCConfig{
		Address:       "tcp://127.0.0.1:18443",
		AuthTokenEnv:  "",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
		TLS: config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert, CertFile: cert, KeyFile: key},
	}
	srv, err := serveGRPC(cfg, fakeEval{})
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

func TestGRPCAuthTokenRejected(t *testing.T) {
	t.Setenv("PF_TOK", "right-token")
	cfg := config.GRPCConfig{
		Address:       "unix://" + filepath.Join(t.TempDir(), "s1.sock"),
		AuthTokenEnv:  "PF_TOK",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
	srv, err := serveGRPC(cfg, fakeEval{})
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
