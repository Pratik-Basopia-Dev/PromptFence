package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "promptfence.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValidInprocess(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "inprocess"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Transport.Mode != ModeInprocess {
		t.Errorf("mode = %q", c.Transport.Mode)
	}
}

func TestLoadValidLocal(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  listen: "127.0.0.1:9000"
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
  local:
    address: "unix:///run/s1.sock"
    pool_size: 4
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.Listen != "127.0.0.1:9000" || c.Transport.Local.Address != "unix:///run/s1.sock" {
		t.Errorf("unexpected: %+v", c)
	}
	if c.Transport.Local.PoolSize != 4 {
		t.Errorf("pool_size = %d", c.Transport.Local.PoolSize)
	}
}

func TestLoadValidRemote(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "https://api.openai.com"
transport:
  mode: "remote"
  remote:
    address: "tcp://s1.example.com:8443"
    auth_token_env: "PF_S1_TOKEN"
    tls:
      enabled: true
      server_name: "s1.example.com"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.Transport.Remote.TLS.Enabled {
		t.Error("tls should be enabled")
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "inprocess"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.Listen != defaultListen {
		t.Errorf("listen default = %q", c.Gateway.Listen)
	}
	if c.Gateway.MaxBodyBytes != defaultMaxBodyBytes {
		t.Errorf("max_body_bytes default = %d", c.Gateway.MaxBodyBytes)
	}
	if c.Transport.Local.MaxFrameBytes != defaultMaxFrameBytes {
		t.Errorf("frame default = %d", c.Transport.Local.MaxFrameBytes)
	}
	if c.Transport.Local.PoolSize != defaultPoolSize {
		t.Errorf("pool default = %d", c.Transport.Local.PoolSize)
	}
	if c.Gateway.ReadHeaderTimeoutMS != defaultReadHeaderTimeoutMS {
		t.Errorf("read header default = %d", c.Gateway.ReadHeaderTimeoutMS)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadMalformedYAML(t *testing.T) {
	if _, err := Load(writeTemp(t, "gateway: [unterminated")); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

func TestValidateRejectsUnknownMode(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "carrier-pigeon"
`)); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestValidateRequiresUpstream(t *testing.T) {
	if _, err := Load(writeTemp(t, `
transport:
  mode: "inprocess"
`)); err == nil {
		t.Fatal("expected error for missing upstream")
	}
}

func TestValidateRejectsBadUpstreamScheme(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "ftp://example.com"
transport:
  mode: "inprocess"
`)); err == nil {
		t.Fatal("expected error for non-http(s) upstream")
	}
}

func TestValidateRejectsNegativeMaxBody(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
  max_body_bytes: -1
transport:
  mode: "inprocess"
`)); err == nil {
		t.Fatal("expected error for negative max_body_bytes")
	}
}

func TestValidateRejectsNonLoopbackListen(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  listen: "0.0.0.0:8787"
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "inprocess"
`)); err == nil {
		t.Fatal("expected error for non-loopback listen")
	}
}

func TestValidateRejectsListenWithoutPort(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  listen: "127.0.0.1"
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "inprocess"
`)); err == nil {
		t.Fatal("expected error for listen without port")
	}
}

func TestLoadAcceptsLoopbackVariants(t *testing.T) {
	for _, listen := range []string{"[::1]:9000", "localhost:9000", "127.0.0.5:9000"} {
		_, err := Load(writeTemp(t, "gateway:\n  listen: \""+listen+"\"\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"inprocess\"\n"))
		if err != nil {
			t.Errorf("Load(listen=%q) unexpected error: %v", listen, err)
		}
	}
}

func TestValidateLocalRequiresAddress(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
`)); err == nil {
		t.Fatal("expected error: local mode requires address")
	}
}

func TestValidateRemoteRequiresTLS(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "https://api.openai.com"
transport:
  mode: "remote"
  remote:
    address: "tcp://s1.example.com:8443"
    tls:
      enabled: false
`)); err == nil {
		t.Fatal("expected error: remote requires TLS")
	}
}

func TestValidateRejectsInsecureSkipVerifyRemote(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "https://api.openai.com"
transport:
  mode: "remote"
  remote:
    address: "tcp://s1.example.com:8443"
    auth_token_env: "PF_S1_TOKEN"
    tls:
      enabled: true
      insecure_skip_verify: true
`)); err == nil {
		t.Fatal("expected error: insecure_skip_verify must be rejected for remote")
	}
}

func TestValidateRemoteRequiresAuth(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "https://api.openai.com"
transport:
  mode: "remote"
  remote:
    address: "tcp://s1.example.com:8443"
    tls:
      enabled: true
`)); err == nil {
		t.Fatal("expected error: remote requires auth token or mTLS cert")
	}
}

func TestValidateLocalTCPRequiresLoopback(t *testing.T) {
	// Non-loopback local tcp is rejected.
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
  local:
    address: "tcp://8.8.8.8:9000"
`)); err == nil {
		t.Fatal("expected error: local tcp must be loopback")
	}
	// Loopback local tcp is accepted.
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
  local:
    address: "tcp://127.0.0.1:9000"
`)); err != nil {
		t.Fatalf("loopback local tcp should be accepted: %v", err)
	}
}

func TestValidateRemoteRejectsUnixAddress(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "https://api.openai.com"
transport:
  mode: "remote"
  remote:
    address: "unix:///run/s1.sock"
    tls:
      enabled: true
`)); err == nil {
		t.Fatal("expected error: remote must be tcp")
	}
}

func TestValidateRejectsBadAddress(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
  local:
    address: "ftp://nope"
`)); err == nil {
		t.Fatal("expected error for bad address scheme")
	}
}

func TestValidateTLSCertKeyTogether(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "https://api.openai.com"
transport:
  mode: "remote"
  remote:
    address: "tcp://s1.example.com:8443"
    tls:
      enabled: true
      cert_file: "/x/cert.pem"
`)); err == nil {
		t.Fatal("expected error: cert without key")
	}
}

func TestValidateRejectsNegativeEndpointFields(t *testing.T) {
	cases := []string{"max_frame_bytes: -1", "pool_size: -1", "retry:\n      max_attempts: -1"}
	for _, field := range cases {
		body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"local\"\n  local:\n    address: \"unix:///run/s1.sock\"\n    " + field + "\n"
		if _, err := Load(writeTemp(t, body)); err == nil {
			t.Errorf("expected error for %q", field)
		}
	}
}

func TestValidateRejectsFrameSmallerThanBody(t *testing.T) {
	// A frame cap below the body cap would let the gateway accept a request the
	// transport then refuses — a fail-closed surprise at call time.
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n  max_body_bytes: 2000000\n" +
		"transport:\n  mode: \"local\"\n  local:\n    address: \"unix:///run/s1.sock\"\n    max_frame_bytes: 1000000\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: frame cap smaller than body cap")
	}
}

func TestValidateAcceptsFrameLargerThanBody(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n  max_body_bytes: 1000000\n" +
		"transport:\n  mode: \"local\"\n  local:\n    address: \"unix:///run/s1.sock\"\n    max_frame_bytes: 2000000\n"
	if _, err := Load(writeTemp(t, body)); err != nil {
		t.Fatalf("frame >= body should be accepted, got %v", err)
	}
}

func TestParseAddress(t *testing.T) {
	cases := []struct {
		in      string
		network string
		address string
		wantErr bool
	}{
		{"unix:///run/s1.sock", "unix", "/run/s1.sock", false},
		{"unix://host/p", "unix", "host/p", false}, // defensive host+path join
		{"tcp://127.0.0.1:8443", "tcp", "127.0.0.1:8443", false},
		{"tcp://host.example:9000", "tcp", "host.example:9000", false},
		{"tcp://noport", "", "", true},
		{"unix://", "", "", true},
		{"ftp://x", "", "", true},
		{"::::", "", "", true},
	}
	for _, c := range cases {
		net, addr, err := ParseAddress(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseAddress(%q): expected error", c.in)
			}
			continue
		}
		if err != nil || net != c.network || addr != c.address {
			t.Errorf("ParseAddress(%q) = (%q,%q,%v), want (%q,%q,nil)", c.in, net, addr, err, c.network, c.address)
		}
	}
}

func TestDurationAccessors(t *testing.T) {
	g := GatewayConfig{
		ReadHeaderTimeoutMS:             1500,
		ShutdownTimeoutMS:               2000,
		IdleTimeoutMS:                   3000,
		UpstreamDialTimeoutMS:           400,
		UpstreamResponseHeaderTimeoutMS: 5000,
		UpstreamTLSHandshakeTimeoutMS:   600,
	}
	checks := []struct {
		got  time.Duration
		want time.Duration
	}{
		{g.ReadHeaderTimeout(), 1500 * time.Millisecond},
		{g.ShutdownTimeout(), 2 * time.Second},
		{g.IdleTimeout(), 3 * time.Second},
		{g.UpstreamDialTimeout(), 400 * time.Millisecond},
		{g.UpstreamResponseHeaderTimeout(), 5 * time.Second},
		{g.UpstreamTLSHandshakeTimeout(), 600 * time.Millisecond},
	}
	for i, c := range checks {
		if c.got != c.want {
			t.Errorf("gateway duration[%d] = %v, want %v", i, c.got, c.want)
		}
	}
	e := EndpointConfig{DialTimeoutMS: 250, CallTimeoutMS: 700, KeepaliveMS: 900, Retry: RetryConfig{BackoffMS: 100}}
	if e.DialTimeout() != 250*time.Millisecond || e.CallTimeout() != 700*time.Millisecond ||
		e.Keepalive() != 900*time.Millisecond || e.RetryBackoff() != 100*time.Millisecond {
		t.Errorf("endpoint durations wrong")
	}
}

func TestEmptyModeDefaultsToInprocess(t *testing.T) {
	c, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Transport.Mode != ModeInprocess {
		t.Errorf("empty mode defaulted to %q, want inprocess", c.Transport.Mode)
	}
}
