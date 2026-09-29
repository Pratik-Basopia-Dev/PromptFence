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

func TestValidateRejectsMaxBodyOverCeiling(t *testing.T) {
	if _, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
  max_body_bytes: 1073741824
`)); err == nil { // 1 GiB > 512 MiB ceiling
		t.Fatal("expected error for max_body_bytes above ceiling")
	}
}

func TestValidateRejectsNegativeTimeouts(t *testing.T) {
	for _, field := range []string{
		"read_header_timeout_ms", "read_timeout_ms", "idle_timeout_ms",
		"shutdown_timeout_ms", "max_conns", "upstream_dial_timeout_ms",
		"upstream_response_header_timeout_ms", "upstream_tls_handshake_timeout_ms",
	} {
		src := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n  " + field + ": -1\n"
		if _, err := Load(writeTemp(t, src)); err == nil {
			t.Errorf("expected error for negative gateway.%s", field)
		}
	}
}

func TestLoadAppliesReadTimeoutAndMaxConnsDefaults(t *testing.T) {
	c, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Gateway.ReadTimeoutMS != defaultReadTimeoutMS {
		t.Errorf("read_timeout_ms default = %d, want %d", c.Gateway.ReadTimeoutMS, defaultReadTimeoutMS)
	}
	if c.Gateway.MaxConns != defaultMaxConns {
		t.Errorf("max_conns default = %d, want %d", c.Gateway.MaxConns, defaultMaxConns)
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
		ReadTimeoutMS:                   7000,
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
		{g.ReadTimeout(), 7 * time.Second},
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

func TestLoadDefaultsSharedMemory(t *testing.T) {
	c, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Transport.Mode != ModeSharedMemory {
		t.Errorf("default mode = %q, want shared_memory", c.Transport.Mode)
	}
	if c.Transport.SharedMemory.DataSize <= 0 {
		t.Errorf("shm defaults not applied: %+v", c.Transport.SharedMemory)
	}
}

// TestMaxConcurrencyDefaultsToMaxInflight pins the two limits staying in step.
// The admission limiter lets max_inflight bodies through; if the transport pool
// were smaller, the surplus would queue for a control connection instead of
// being evaluated, so one slow extraction would delay unrelated captures.
func TestMaxConcurrencyDefaultsToMaxInflight(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
  max_inflight: 24
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.Transport.SharedMemory.MaxConcurrency; got != 24 {
		t.Fatalf("max_concurrency = %d, want it to follow max_inflight (24)", got)
	}
}

func TestMaxConcurrencyExplicitValueWins(t *testing.T) {
	c, err := Load(writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
  max_inflight: 24
transport:
  mode: shared_memory
  shared_memory:
    data_path: "/t/d"
    max_concurrency: 4
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.Transport.SharedMemory.MaxConcurrency; got != 4 {
		t.Fatalf("max_concurrency = %d, want the configured 4", got)
	}
}

// TestMaxConcurrencyDefaultedWhenInflightUnlimited covers max_inflight: 0
// ("unlimited"): zero is not a usable pool size, so the transport must fall back
// to its own default rather than build a pool nothing can be acquired from.
func TestMaxConcurrencyDefaultedWhenInflightUnlimited(t *testing.T) {
	c := Config{}
	c.Gateway.MaxInflight = 0
	c.applyDefaults()
	if got := c.Transport.SharedMemory.MaxConcurrency; got < 1 {
		t.Fatalf("max_concurrency = %d, want a usable default", got)
	}
}

func TestValidateRejectsOutOfRangeMaxConcurrency(t *testing.T) {
	for _, v := range []int{-1, maxAllowedConcurrency + 1} {
		s := SharedMemoryConfig{
			ControlSocket:  "unix:///t/s.sock",
			DataPath:       "/t/d",
			DataSize:       minDataSize,
			MaxConcurrency: v,
		}
		if err := s.validate(0); err == nil {
			t.Errorf("max_concurrency %d accepted, want rejected", v)
		}
	}
}

func TestValidateAcceptsSerializedMaxConcurrency(t *testing.T) {
	// 1 is a legitimate choice: a deliberately serialized deployment.
	s := SharedMemoryConfig{
		ControlSocket:  "unix:///t/s.sock",
		DataPath:       "/t/d",
		DataSize:       minDataSize,
		MaxConcurrency: 1,
	}
	if err := s.validate(0); err != nil {
		t.Fatalf("max_concurrency 1 rejected: %v", err)
	}
}

func TestValidateShmControlSocketMustBeUnix(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"tcp://127.0.0.1:9\"\n    data_path: \"/t/d\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: shm control_socket must be unix")
	}
}

func TestValidateRejectsUnknownMode(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: carrier-pigeon\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestParseAddress(t *testing.T) {
	cases := []struct {
		in, network, address string
		wantErr              bool
	}{
		{"unix:///run/s1.sock", "unix", "/run/s1.sock", false},
		{"tcp://127.0.0.1:8443", "tcp", "127.0.0.1:8443", false},
		{"tcp://noport", "", "", true},
		{"unix://", "", "", true},
		{"ftp://x", "", "", true},
		{"::::", "", "", true},
	}
	for _, c := range cases {
		n, a, err := ParseAddress(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseAddress(%q): expected error", c.in)
			}
			continue
		}
		if err != nil || n != c.network || a != c.address {
			t.Errorf("ParseAddress(%q)=(%q,%q,%v)", c.in, n, a, err)
		}
	}
}

func TestValidateShmDataSizeTooSmall(t *testing.T) {
	// data_size below the minimum must fail validation.
	c := Config{Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
		Transport: TransportConfig{Mode: ModeSharedMemory, SharedMemory: SharedMemoryConfig{ControlSocket: "unix:///t/s.sock", DataPath: "/t/d", DataSize: 100}}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error: data_size too small")
	}
}

func TestSharedMemoryDurationAccessors(t *testing.T) {
	s := SharedMemoryConfig{
		DialTimeoutMS: 1500,
		CallTimeoutMS: 3000,
	}
	if s.DialTimeout() != 1500*time.Millisecond {
		t.Errorf("DialTimeout = %v, want 1500ms", s.DialTimeout())
	}
	if s.CallTimeout() != 3000*time.Millisecond {
		t.Errorf("CallTimeout = %v, want 3000ms", s.CallTimeout())
	}
	// Test zero case
	s2 := SharedMemoryConfig{}
	if s2.DialTimeout() != 0 {
		t.Errorf("DialTimeout unset = %v, want 0", s2.DialTimeout())
	}
	if s2.CallTimeout() != 0 {
		t.Errorf("CallTimeout unset = %v, want 0", s2.CallTimeout())
	}
}

func TestValidateShmMissingDataPath(t *testing.T) {
	// data_path is defaulted by applyDefaults, so test via direct struct
	c := Config{
		Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
		Transport: TransportConfig{
			Mode: ModeSharedMemory,
			SharedMemory: SharedMemoryConfig{
				ControlSocket: "unix:///t/s.sock",
				DataPath:      "", // empty
				DataSize:      1 << 20,
			},
		},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error: data_path required")
	}
}

func TestValidateShmControlSocketInvalidScheme(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"tcp://127.0.0.1:9\"\n    data_path: \"/t/d\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: shm control_socket must be unix")
	}
}

// --- resource ceilings -------------------------------------------------------

func TestMaxInflightDefaultAndOverride(t *testing.T) {
	c, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.MaxInflight != defaultMaxInflight {
		t.Errorf("max_inflight default = %d, want %d", c.Gateway.MaxInflight, defaultMaxInflight)
	}
	c2, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n  max_inflight: 3\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c2.Gateway.MaxInflight != 3 {
		t.Errorf("max_inflight = %d, want 3", c2.Gateway.MaxInflight)
	}
}

func TestMaxInflightRejectsNegative(t *testing.T) {
	if _, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n  max_inflight: -1\n")); err == nil {
		t.Fatal("expected error: max_inflight must not be negative")
	}
}

// TestValidateShmRejectsOversizedDataSize: pf_data is a single file-backed
// mmap, so an unbounded data_size can request an allocation no device can serve.
func TestValidateShmRejectsOversizedDataSize(t *testing.T) {
	c := Config{
		Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
		Transport: TransportConfig{Mode: ModeSharedMemory, SharedMemory: SharedMemoryConfig{
			ControlSocket: "unix:///t/s.sock", DataPath: "/t/d",
			DataSize: maxAllowedDataSize + 1,
		}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected rejection of oversized data_size")
	}
}

func TestValidateShmAcceptsDefaultDataSize(t *testing.T) {
	c, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n"))
	if err != nil {
		t.Fatalf("the shipped defaults must pass validation: %v", err)
	}
	s := c.Transport.SharedMemory
	if s.DataSize > maxAllowedDataSize {
		t.Errorf("default data_size %d exceeds the ceiling", s.DataSize)
	}
}
