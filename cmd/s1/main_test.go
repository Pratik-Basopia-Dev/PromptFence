package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestRunBadAddress(t *testing.T) {
	if err := runContext(context.Background(), []string{"-address", "ftp://nope"}, discard()); err == nil {
		t.Fatal("expected error for bad address")
	}
}

// TestRunWrapper exercises run() (which installs signal handling then delegates
// to runContext) via a fast-failing flag parse.
func TestRunWrapper(t *testing.T) {
	if err := run([]string{"-unknown-flag"}, discard()); err == nil {
		t.Fatal("expected flag parse error from run")
	}
}

func TestRunBadFlag(t *testing.T) {
	if err := runContext(context.Background(), []string{"-unknown"}, discard()); err == nil {
		t.Fatal("expected flag parse error")
	}
}

func TestServerTLSValidation(t *testing.T) {
	if _, err := serverTLS("cert.pem", "", ""); err == nil {
		t.Error("cert without key should error")
	}
	if _, err := serverTLS("", "", "ca.pem"); err == nil {
		t.Error("client CA without server cert should error")
	}
	if conf, err := serverTLS("", "", ""); err != nil || conf != nil {
		t.Errorf("no TLS files should yield (nil,nil), got (%v,%v)", conf, err)
	}
	if _, err := serverTLS("/nonexistent/cert.pem", "/nonexistent/key.pem", ""); err == nil {
		t.Error("missing cert files should error")
	}
}

func TestServerTLSSuccess(t *testing.T) {
	cert, key, ca := writeCertFiles(t)

	// Server TLS without client CA.
	conf, err := serverTLS(cert, key, "")
	if err != nil || conf == nil || len(conf.Certificates) != 1 {
		t.Fatalf("serverTLS: conf=%v err=%v", conf, err)
	}
	if conf.ClientAuth != tls.NoClientCert {
		t.Error("no client CA should not require client certs")
	}

	// With client CA -> mutual TLS.
	mconf, err := serverTLS(cert, key, ca)
	if err != nil {
		t.Fatalf("serverTLS mTLS: %v", err)
	}
	if mconf.ClientAuth != tls.RequireAndVerifyClientCert || mconf.ClientCAs == nil {
		t.Error("client CA should enable RequireAndVerifyClientCert")
	}

	// Bad client CA file.
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("nope"), 0o600)
	if _, err := serverTLS(cert, key, bad); err == nil {
		t.Error("bad client CA should error")
	}
}

// writeCertFiles writes a self-signed cert/key/CA to temp files.
func writeCertFiles(t *testing.T) (certPath, keyPath, caPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "localhost"},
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

func TestRunServesAndShutsDown(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s1.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runContext(ctx, []string{"-address", "unix://" + sock}, discard()) }()

	// Wait until the socket accepts a connection, then shut down.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if c, err := net.Dial("unix", sock); err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("s1 did not start listening in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("s1 did not shut down in time")
	}
}
