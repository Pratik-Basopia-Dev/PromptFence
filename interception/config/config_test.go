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

func TestLoadValid(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  listen: "127.0.0.1:9000"
  upstream: "http://127.0.0.1:11434"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.Listen != "127.0.0.1:9000" || c.Gateway.Upstream != "http://127.0.0.1:11434" {
		t.Errorf("unexpected: %+v", c)
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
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

func TestValidateRequiresUpstream(t *testing.T) {
	if _, err := Load(writeTemp(t, "gateway:\n  listen: \"127.0.0.1:8787\"\n")); err == nil {
		t.Fatal("expected error for missing upstream")
	}
}

func TestValidateRejectsBadUpstreamScheme(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "ftp://example.com"
`)); err == nil {
		t.Fatal("expected error for non-http(s) upstream")
	}
}

func TestValidateRejectsNegativeMaxBody(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
  max_body_bytes: -1
`)); err == nil {
		t.Fatal("expected error for negative max_body_bytes")
	}
}

func TestValidateRejectsNonLoopbackListen(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  listen: "0.0.0.0:8787"
  upstream: "http://127.0.0.1:11434"
`)); err == nil {
		t.Fatal("expected error for non-loopback listen")
	}
}

func TestValidateRejectsListenWithoutPort(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  listen: "127.0.0.1"
  upstream: "http://127.0.0.1:11434"
`)); err == nil {
		t.Fatal("expected error for listen without port")
	}
}

func TestLoadAcceptsLoopbackVariants(t *testing.T) {
	for _, listen := range []string{"[::1]:9000", "localhost:9000", "127.0.0.5:9000"} {
		_, err := Load(writeTemp(t, "gateway:\n  listen: \""+listen+"\"\n  upstream: \"http://127.0.0.1:11434\"\n"))
		if err != nil {
			t.Errorf("Load(listen=%q) unexpected error: %v", listen, err)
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
}
