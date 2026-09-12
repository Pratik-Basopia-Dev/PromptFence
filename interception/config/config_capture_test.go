package config

import "testing"

// boolPtr is a tiny helper for asserting on the *bool surface toggles.
func boolPtr(b bool) *bool { return &b }

func TestCaptureDefaultsAllOn(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cap := c.Capture
	if cap.IngestListen != defaultIngestListen {
		t.Errorf("ingest_listen default = %q, want %q", cap.IngestListen, defaultIngestListen)
	}
	if cap.MITM.Listen != defaultMITMListen {
		t.Errorf("mitm.listen default = %q, want %q", cap.MITM.Listen, defaultMITMListen)
	}
	// Every surface must default ON when unset.
	for _, tc := range []struct {
		name string
		on   bool
	}{
		{"browser", cap.Browser.IsEnabled()},
		{"hooks", cap.Hooks.IsEnabled()},
		{"mcp", cap.MCP.IsEnabled()},
		{"base_url", cap.BaseURL.IsEnabled()},
		{"mitm", cap.MITM.IsEnabled()},
	} {
		if !tc.on {
			t.Errorf("surface %s defaulted OFF, want ON", tc.name)
		}
	}
	// applyDefaults makes the default-on explicit (non-nil pointer).
	if cap.Browser.Enabled == nil || cap.MITM.Enabled == nil {
		t.Error("applyDefaults should set explicit (non-nil) enabled pointers")
	}
}

func TestCaptureExplicitDisable(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
capture:
  mitm:
    enabled: false
  browser:
    enabled: false
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Capture.MITM.IsEnabled() {
		t.Error("mitm explicitly disabled but IsEnabled() = true")
	}
	if c.Capture.Browser.IsEnabled() {
		t.Error("browser explicitly disabled but IsEnabled() = true")
	}
	// Untouched surfaces stay on.
	if !c.Capture.Hooks.IsEnabled() || !c.Capture.MCP.IsEnabled() || !c.Capture.BaseURL.IsEnabled() {
		t.Error("unspecified surfaces should remain ON")
	}
}

// TestSurfaceIsEnabledSemantics pins the nil/true/false truth table for the
// accessor directly, independent of Load/defaults.
func TestSurfaceIsEnabledSemantics(t *testing.T) {
	tests := []struct {
		name string
		ptr  *bool
		want bool
	}{
		{"nil (unset) => on", nil, true},
		{"explicit true", boolPtr(true), true},
		{"explicit false", boolPtr(false), false},
	}
	for _, tc := range tests {
		if got := (SurfaceConfig{Enabled: tc.ptr}).IsEnabled(); got != tc.want {
			t.Errorf("%s: SurfaceConfig.IsEnabled() = %v, want %v", tc.name, got, tc.want)
		}
		if got := (MITMConfig{Enabled: tc.ptr}).IsEnabled(); got != tc.want {
			t.Errorf("%s: MITMConfig.IsEnabled() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCaptureCustomAddresses(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  listen: "127.0.0.1:9000"
  upstream: "http://127.0.0.1:11434"
capture:
  ingest_listen: "127.0.0.1:9788"
  mitm:
    listen: "localhost:9080"
    ca_dir: "/tmp/pf-ca"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Capture.IngestListen != "127.0.0.1:9788" {
		t.Errorf("ingest_listen = %q", c.Capture.IngestListen)
	}
	if c.Capture.MITM.Listen != "localhost:9080" || c.Capture.MITM.CADir != "/tmp/pf-ca" {
		t.Errorf("mitm = %+v", c.Capture.MITM)
	}
}

func TestCaptureRejectsNonLoopbackIngest(t *testing.T) {
	_, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
capture:
  ingest_listen: "0.0.0.0:8788"
`))
	if err == nil {
		t.Fatal("expected error for non-loopback ingest_listen")
	}
}

func TestCaptureRejectsNonLoopbackMITM(t *testing.T) {
	_, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
capture:
  mitm:
    listen: "192.168.1.5:8080"
`))
	if err == nil {
		t.Fatal("expected error for non-loopback mitm.listen")
	}
}

func TestCaptureRejectsMalformedIngest(t *testing.T) {
	_, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
capture:
  ingest_listen: "not-a-host-port"
`))
	if err == nil {
		t.Fatal("expected error for malformed ingest_listen")
	}
}

// TestCapturePortCollision drives the collision matrix directly through
// Validate so we can toggle enablement precisely. Defaults would never collide
// (8787 gateway / 8788 ingest / 8080 mitm), so we force clashes.
func TestCapturePortCollision(t *testing.T) {
	base := func() Config {
		c := Config{
			Gateway: GatewayConfig{Listen: "127.0.0.1:8787", Upstream: "http://127.0.0.1:11434"},
		}
		c.applyDefaults()
		return c
	}

	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr bool
	}{
		{
			name:    "defaults do not collide",
			mutate:  func(c *Config) {},
			wantErr: false,
		},
		{
			name: "ingest vs mitm same port, both enabled",
			mutate: func(c *Config) {
				c.Capture.IngestListen = "127.0.0.1:8080" // == mitm default
			},
			wantErr: true,
		},
		{
			name: "ingest vs mitm same port but mitm disabled",
			mutate: func(c *Config) {
				c.Capture.IngestListen = "127.0.0.1:8080"
				c.Capture.MITM.Enabled = boolPtr(false)
			},
			wantErr: false,
		},
		{
			name: "ingest clash but all cert-free surfaces disabled => ingest never binds",
			mutate: func(c *Config) {
				c.Capture.IngestListen = "127.0.0.1:8080"
				c.Capture.Browser.Enabled = boolPtr(false)
				c.Capture.Hooks.Enabled = boolPtr(false)
				c.Capture.MCP.Enabled = boolPtr(false)
			},
			wantErr: false,
		},
		{
			name: "base_url gateway vs ingest same port, both enabled",
			mutate: func(c *Config) {
				c.Capture.IngestListen = "127.0.0.1:8787" // == gateway.listen
			},
			wantErr: true,
		},
		{
			name: "base_url gateway vs ingest same port but base_url disabled",
			mutate: func(c *Config) {
				c.Capture.IngestListen = "127.0.0.1:8787"
				c.Capture.BaseURL.Enabled = boolPtr(false)
			},
			wantErr: false,
		},
		{
			name: "one cert-free surface still on keeps ingest bound (clash stands)",
			mutate: func(c *Config) {
				c.Capture.IngestListen = "127.0.0.1:8080"
				c.Capture.Browser.Enabled = boolPtr(false)
				c.Capture.Hooks.Enabled = boolPtr(false)
				// mcp left ON => ingest binds => collides with mitm
			},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(&c)
			err := c.Validate()
			if tc.wantErr && err == nil {
				t.Fatal("expected collision error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
