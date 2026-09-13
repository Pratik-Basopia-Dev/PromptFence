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
	if c.Transport.SharedMemory.Slots <= 0 || c.Transport.SharedMemory.SlotBytes <= 0 {
		t.Errorf("shm defaults not applied: %+v", c.Transport.SharedMemory)
	}
}

func TestValidateShmSlotBytesMustCoverBody(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n  max_body_bytes: 2000000\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"unix:///t/s.sock\"\n    arena_path: \"/t/a\"\n    slot_bytes: 1000000\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: slot_bytes < max_body_bytes")
	}
}

func TestValidateShmControlSocketMustBeUnix(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"tcp://127.0.0.1:9\"\n    arena_path: \"/t/a\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: shm control_socket must be unix")
	}
}

func TestValidateGRPCRemoteRequiresTLSAndAuth(t *testing.T) {
	// tcp without tls -> error
	noTLS := "gateway:\n  upstream: \"https://api.openai.com\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"tcp://s1.example.com:8443\"\n"
	if _, err := Load(writeTemp(t, noTLS)); err == nil {
		t.Fatal("expected error: grpc tcp requires tls")
	}
	// tls enabled but no auth -> error
	noAuth := "gateway:\n  upstream: \"https://api.openai.com\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"tcp://s1.example.com:8443\"\n    tls:\n      enabled: true\n"
	if _, err := Load(writeTemp(t, noAuth)); err == nil {
		t.Fatal("expected error: grpc remote requires auth")
	}
	// insecure_skip_verify -> error
	skip := "gateway:\n  upstream: \"https://api.openai.com\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"tcp://s1.example.com:8443\"\n    auth_token_env: T\n    tls:\n      enabled: true\n      insecure_skip_verify: true\n"
	if _, err := Load(writeTemp(t, skip)); err == nil {
		t.Fatal("expected error: insecure_skip_verify forbidden for remote")
	}
}

func TestValidateGRPCLocalUnixOK(t *testing.T) {
	ok := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"unix:///run/s1.sock\"\n"
	if _, err := Load(writeTemp(t, ok)); err != nil {
		t.Fatalf("grpc unix local should be accepted: %v", err)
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

func TestValidateGRPCCertWithoutKey(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"unix:///run/s1.sock\"\n    tls:\n      cert_file: \"/x/c.pem\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: cert without key")
	}
}

func TestValidateShmSlotsMustBePositive(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"unix:///t/s.sock\"\n    arena_path: \"/t/a\"\n    slots: 0\n    slot_bytes: 33554432\n"
	// slots:0 is replaced by default via applyDefaults, so force via direct struct instead:
	c := Config{Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
		Transport: TransportConfig{Mode: ModeSharedMemory, SharedMemory: SharedMemoryConfig{ControlSocket: "unix:///t/s.sock", ArenaPath: "/t/a", Slots: 0, SlotBytes: 1}}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error: slots must be > 0")
	}
	_ = body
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

func TestGRPCDurationAccessors(t *testing.T) {
	g := GRPCConfig{
		DialTimeoutMS: 2000,
		CallTimeoutMS: 4000,
		KeepaliveMS:   1000,
	}
	if g.DialTimeout() != 2000*time.Millisecond {
		t.Errorf("DialTimeout = %v, want 2000ms", g.DialTimeout())
	}
	if g.CallTimeout() != 4000*time.Millisecond {
		t.Errorf("CallTimeout = %v, want 4000ms", g.CallTimeout())
	}
	if g.Keepalive() != 1000*time.Millisecond {
		t.Errorf("Keepalive = %v, want 1000ms", g.Keepalive())
	}
	// Test zero case
	g2 := GRPCConfig{}
	if g2.DialTimeout() != 0 {
		t.Errorf("DialTimeout unset = %v, want 0", g2.DialTimeout())
	}
	if g2.CallTimeout() != 0 {
		t.Errorf("CallTimeout unset = %v, want 0", g2.CallTimeout())
	}
	if g2.Keepalive() != 0 {
		t.Errorf("Keepalive unset = %v, want 0", g2.Keepalive())
	}
}

func TestValidateShmMissingArenaPath(t *testing.T) {
	// arena_path is defaulted by applyDefaults, so test via direct struct
	c := Config{
		Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
		Transport: TransportConfig{
			Mode: ModeSharedMemory,
			SharedMemory: SharedMemoryConfig{
				ControlSocket: "unix:///t/s.sock",
				ArenaPath:     "", // empty
				Slots:         1,
				SlotBytes:     1,
			},
		},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error: arena_path required")
	}
}

func TestValidateGRPCMissingAddress(t *testing.T) {
	// grpc address is defaulted by applyDefaults, so test via direct struct
	c := Config{
		Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
		Transport: TransportConfig{
			Mode: ModeGRPC,
			GRPC: GRPCConfig{
				Address: "", // empty
			},
		},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error: grpc address required")
	}
}

func TestValidateGRPCInvalidAddressScheme(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"ftp://invalid\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: grpc address must be unix or tcp")
	}
}

func TestValidateShmControlSocketInvalidScheme(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"tcp://127.0.0.1:9\"\n    arena_path: \"/t/a\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: shm control_socket must be unix")
	}
}

func TestValidateGRPCKeyWithoutCert(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"unix:///run/s1.sock\"\n    tls:\n      key_file: \"/x/k.pem\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: key without cert")
	}
}

func TestValidateGRPCRemoteNoAuth(t *testing.T) {
	body := "gateway:\n  upstream: \"https://api.openai.com\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"tcp://s1.example.com:8443\"\n    tls:\n      enabled: true\n      ca_file: \"/x/ca.pem\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: grpc remote requires auth token or mTLS cert")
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

// TestValidateShmRejectsOversizedGeometry: slots x slot_bytes is mapped for the
// whole process lifetime, so an unbounded geometry is either a huge permanent
// mapping or (large enough) an int64 overflow in the size computation.
func TestValidateShmRejectsOversizedGeometry(t *testing.T) {
	cases := []struct {
		name  string
		slots int
		bytes int64
	}{
		{"too many slots", maxAllowedSlots + 1, 1 << 20},
		{"slot too large", 2, maxAllowedSlotBytes + 1},
		{"arena total too large", maxAllowedSlots, maxAllowedSlotBytes},
		{"overflowing product", 1 << 30, 1 << 40},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{
				Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
				Transport: TransportConfig{Mode: ModeSharedMemory, SharedMemory: SharedMemoryConfig{
					ControlSocket: "unix:///t/s.sock", ArenaPath: "/t/a",
					Slots: tc.slots, SlotBytes: tc.bytes,
				}},
			}
			if err := c.Validate(); err == nil {
				t.Fatalf("expected rejection of slots=%d slot_bytes=%d", tc.slots, tc.bytes)
			}
		})
	}
}

func TestValidateShmAcceptsDefaultGeometry(t *testing.T) {
	c, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n"))
	if err != nil {
		t.Fatalf("the shipped defaults must pass validation: %v", err)
	}
	s := c.Transport.SharedMemory
	if int64(s.Slots)*(s.SlotBytes+4) > maxAllowedArenaBytes {
		t.Errorf("default geometry %d x %d exceeds the arena ceiling", s.Slots, s.SlotBytes)
	}
}
