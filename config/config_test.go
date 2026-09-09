package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "promptfence.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValidLocal(t *testing.T) {
	p := writeTemp(t, `
gateway:
  listen: "127.0.0.1:9000"
  upstream: "http://127.0.0.1:11434"
  max_body_bytes: 1048576
transport:
  mode: "local"
`)
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.Listen != "127.0.0.1:9000" {
		t.Errorf("listen = %q", c.Gateway.Listen)
	}
	if c.Gateway.MaxBodyBytes != 1048576 {
		t.Errorf("max_body_bytes = %d", c.Gateway.MaxBodyBytes)
	}
	if c.Transport.Mode != ModeLocal {
		t.Errorf("mode = %q", c.Transport.Mode)
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	p := writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
`)
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.Listen != "127.0.0.1:8787" {
		t.Errorf("default listen = %q", c.Gateway.Listen)
	}
	if c.Gateway.MaxBodyBytes != 8<<20 {
		t.Errorf("default max_body_bytes = %d", c.Gateway.MaxBodyBytes)
	}
}

func TestValidateRejectsUnknownMode(t *testing.T) {
	p := writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "carrier-pigeon"
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestValidateRequiresUpstream(t *testing.T) {
	p := writeTemp(t, `
transport:
  mode: "local"
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for missing upstream")
	}
}

func TestValidateRejectsNonLoopbackListen(t *testing.T) {
	p := writeTemp(t, `
gateway:
  listen: "0.0.0.0:8787"
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for non-loopback listen address")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadMalformedYAML(t *testing.T) {
	p := writeTemp(t, "gateway: [unterminated")
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

func TestValidateRejectsNegativeMaxBody(t *testing.T) {
	p := writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
  max_body_bytes: -1
transport:
  mode: "local"
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for negative max_body_bytes")
	}
}

func TestValidateRejectsListenWithoutPort(t *testing.T) {
	p := writeTemp(t, `
gateway:
  listen: "127.0.0.1"
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for listen without port")
	}
}

func TestLoadAcceptsLoopbackVariants(t *testing.T) {
	for _, listen := range []string{"[::1]:9000", "localhost:9000", "127.0.0.5:9000"} {
		p := writeTemp(t, "gateway:\n  listen: \""+listen+"\"\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: \"local\"\n")
		if _, err := Load(p); err != nil {
			t.Errorf("Load(listen=%q) unexpected error: %v", listen, err)
		}
	}
}
