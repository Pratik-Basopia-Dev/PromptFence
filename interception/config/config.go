// Package config loads and validates promptfence.yaml. Validation runs at load so
// the process fails fast at startup, never mid-request.
//
// The config is data only. Durations are stored as milliseconds (ints) in the
// file and exposed as time.Duration through accessor methods, so call sites do
// not repeat the *time.Millisecond conversion.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Transport modes.
const (
	ModeSharedMemory = "shared_memory"
	ModeGRPC         = "grpc"
)

// Defaults. Chosen for low-end devices: bounded bodies, short dials, generous
// streaming windows.
const (
	defaultListen       = "127.0.0.1:8787"
	defaultMaxBodyBytes = 8 << 20 // 8 MiB

	defaultReadHeaderTimeoutMS   = 10_000
	defaultReadTimeoutMS         = 60_000
	defaultIdleTimeoutMS         = 120_000
	defaultShutdownTimeoutMS     = 10_000
	defaultMaxConns              = 1_024
	defaultMaxInflight           = 16
	defaultUpDialTimeoutMS       = 5_000
	defaultUpRespHeaderTimeoutMS = 30_000
	defaultUpTLSHandshakeMS      = 10_000

	// maxAllowedBodyBytes caps what max_body_bytes may be configured to. Each
	// in-path surface buffers a full request body in memory (io.ReadAll bounded
	// by this limit), so an absurd value would let a single request exhaust
	// memory on the low-end devices this runs on. The default (8 MiB) sits far
	// below this ceiling; the ceiling only rejects pathological config.
	maxAllowedBodyBytes = 512 << 20 // 512 MiB

	// Shared-memory arena ceilings. The arena is a single file-backed mmap sized
	// slots*(4+slot_bytes)+header, created eagerly at startup and resident for the
	// process lifetime. Without ceilings a typo (slots: 100000) either overflows
	// the int64 size computation or asks the kernel for a mapping far larger than
	// a low-end laptop has address space/page cache for. These bound the geometry
	// itself; arena_bytes bounds the product.
	maxAllowedSlots      = 256
	maxAllowedSlotBytes  = 512 << 20 // 512 MiB, matches the body ceiling
	maxAllowedArenaBytes = 1 << 30   // 1 GiB total mapping

	defaultSlots       = 8
	defaultSlotBytes   = 16 << 20 // 16 MiB (>= default body + envelope)
	defaultDialMS      = 2_000
	defaultCallMS      = 5_000
	defaultKeepaliveMS = 30_000
	defaultControlSock = "unix:///run/promptfence/s1-control.sock"
	defaultArenaPath   = "/run/promptfence/s1-arena"
	defaultGRPCAddress = "unix:///run/promptfence/s1.sock"

	// Capture-surface defaults. The ingest endpoint is the cert-free entry point
	// shared by the browser and MCP surfaces; MITM binds its own port.
	defaultIngestListen = "127.0.0.1:8788"
	defaultMITMListen   = "127.0.0.1:8080"
)

// Config is the whole configuration tree.
type Config struct {
	Gateway   GatewayConfig   `yaml:"gateway"`
	Transport TransportConfig `yaml:"transport"`
	Capture   CaptureConfig   `yaml:"capture"`
}

// CaptureConfig selects which capture surfaces S0 runs. Every surface defaults
// ON; set its `enabled: false` to turn it off. The browser and MCP surfaces are
// certificate-free — they post plaintext to the shared loopback ingest endpoint
// and enforce the returned verdict client-side. base_url reuses the loopback
// reverse-proxy gateway. mitm is the only surface that needs a trusted CA, and
// it is scoped to applications that cannot be reconfigured to a base URL
// (standalone ChatGPT/Claude desktop and other native clients).
//
// All listeners are loopback-only (validated at load) so S0 never exposes a
// capture port off-device.
type CaptureConfig struct {
	// IngestListen is the loopback address of the shared verdict-only endpoint
	// that the certificate-free surfaces (browser/mcp) post to.
	IngestListen string `yaml:"ingest_listen"`

	Browser SurfaceConfig `yaml:"browser"`
	MCP     SurfaceConfig `yaml:"mcp"`
	BaseURL SurfaceConfig `yaml:"base_url"`
	MITM    MITMConfig    `yaml:"mitm"`
}

// SurfaceConfig is the per-surface toggle. Enabled is a pointer so an omitted
// key means "default on": nil (unset) is treated as enabled, and only an
// explicit `enabled: false` disables the surface. A plain bool cannot express
// this because its zero value (false) is indistinguishable from "unset".
type SurfaceConfig struct {
	Enabled *bool `yaml:"enabled"`
}

// IsEnabled reports whether the surface runs. Unset (nil) defaults to on.
func (s SurfaceConfig) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// MITMConfig configures the scoped HTTPS MITM surface. Unlike the cert-free
// surfaces it terminates TLS, so it needs a local CA whose certificate is
// trusted by the target apps (installed via MDM in production).
type MITMConfig struct {
	Enabled *bool  `yaml:"enabled"`
	Listen  string `yaml:"listen"`
	CADir   string `yaml:"ca_dir"`
}

// IsEnabled reports whether the MITM surface runs. Unset (nil) defaults to on.
func (m MITMConfig) IsEnabled() bool { return m.Enabled == nil || *m.Enabled }

// GatewayConfig configures the loopback capture gateway and its upstream client.
type GatewayConfig struct {
	Listen       string `yaml:"listen"`
	Upstream     string `yaml:"upstream"`
	MaxBodyBytes int64  `yaml:"max_body_bytes"`

	ReadHeaderTimeoutMS int `yaml:"read_header_timeout_ms"`
	ReadTimeoutMS       int `yaml:"read_timeout_ms"`
	IdleTimeoutMS       int `yaml:"idle_timeout_ms"`
	ShutdownTimeoutMS   int `yaml:"shutdown_timeout_ms"`

	// MaxConns bounds concurrently accepted connections per capture surface, so
	// a runaway local client cannot exhaust file descriptors/goroutines. 0 means
	// unlimited.
	MaxConns int `yaml:"max_conns"`

	// MaxInflight bounds how many requests may hold a buffered body at once,
	// across every surface (they share one limiter). MaxConns alone does not bound
	// memory: each admitted request buffers up to MaxBodyBytes, so peak RSS is
	// MaxInflight*MaxBodyBytes rather than MaxConns*MaxBodyBytes. Requests over
	// the limit wait briefly, then are refused (fail-closed 503). 0 means
	// unlimited, which is only appropriate for tests.
	MaxInflight int `yaml:"max_inflight"`

	UpstreamDialTimeoutMS           int `yaml:"upstream_dial_timeout_ms"`
	UpstreamResponseHeaderTimeoutMS int `yaml:"upstream_response_header_timeout_ms"`
	UpstreamTLSHandshakeTimeoutMS   int `yaml:"upstream_tls_handshake_timeout_ms"`
}

type TransportConfig struct {
	Mode         string             `yaml:"mode"`
	SharedMemory SharedMemoryConfig `yaml:"shared_memory"`
	GRPC         GRPCConfig         `yaml:"grpc"`
}

type SharedMemoryConfig struct {
	ControlSocket string `yaml:"control_socket"`
	ArenaPath     string `yaml:"arena_path"`
	Slots         int    `yaml:"slots"`
	SlotBytes     int64  `yaml:"slot_bytes"`
	AuthTokenEnv  string `yaml:"auth_token_env"`
	DialTimeoutMS int    `yaml:"dial_timeout_ms"`
	CallTimeoutMS int    `yaml:"call_timeout_ms"`
}

func (s SharedMemoryConfig) DialTimeout() time.Duration { return ms(s.DialTimeoutMS) }
func (s SharedMemoryConfig) CallTimeout() time.Duration { return ms(s.CallTimeoutMS) }

type GRPCConfig struct {
	Address       string    `yaml:"address"`
	AuthTokenEnv  string    `yaml:"auth_token_env"`
	DialTimeoutMS int       `yaml:"dial_timeout_ms"`
	CallTimeoutMS int       `yaml:"call_timeout_ms"`
	KeepaliveMS   int       `yaml:"keepalive_ms"`
	TLS           TLSConfig `yaml:"tls"`
}

func (g GRPCConfig) DialTimeout() time.Duration { return ms(g.DialTimeoutMS) }
func (g GRPCConfig) CallTimeout() time.Duration { return ms(g.CallTimeoutMS) }
func (g GRPCConfig) Keepalive() time.Duration   { return ms(g.KeepaliveMS) }

type TLSConfig struct {
	Enabled            bool   `yaml:"enabled"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	ServerName         string `yaml:"server_name"`
	CAFile             string `yaml:"ca_file"`
	CertFile           string `yaml:"cert_file"`
	KeyFile            string `yaml:"key_file"`
}

// Load reads and validates the config file at path.
func Load(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: read %s: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return Config{}, fmt.Errorf("config: parse %s: %w", path, err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// applyDefaults fills every unset field with its default, so later validation and
// all call sites see a fully-populated config.
func (c *Config) applyDefaults() {
	g := &c.Gateway
	if g.Listen == "" {
		g.Listen = defaultListen
	}
	setDefaultInt64(&g.MaxBodyBytes, defaultMaxBodyBytes)
	setDefaultInt(&g.ReadHeaderTimeoutMS, defaultReadHeaderTimeoutMS)
	setDefaultInt(&g.ReadTimeoutMS, defaultReadTimeoutMS)
	setDefaultInt(&g.IdleTimeoutMS, defaultIdleTimeoutMS)
	setDefaultInt(&g.ShutdownTimeoutMS, defaultShutdownTimeoutMS)
	setDefaultInt(&g.MaxConns, defaultMaxConns)
	setDefaultInt(&g.MaxInflight, defaultMaxInflight)
	setDefaultInt(&g.UpstreamDialTimeoutMS, defaultUpDialTimeoutMS)
	setDefaultInt(&g.UpstreamResponseHeaderTimeoutMS, defaultUpRespHeaderTimeoutMS)
	setDefaultInt(&g.UpstreamTLSHandshakeTimeoutMS, defaultUpTLSHandshakeMS)

	t := &c.Transport
	if t.Mode == "" {
		t.Mode = ModeSharedMemory
	}
	if t.SharedMemory.ControlSocket == "" {
		t.SharedMemory.ControlSocket = defaultControlSock
	}
	if t.SharedMemory.ArenaPath == "" {
		t.SharedMemory.ArenaPath = defaultArenaPath
	}
	setDefaultInt(&t.SharedMemory.Slots, defaultSlots)
	setDefaultInt64(&t.SharedMemory.SlotBytes, defaultSlotBytes)
	setDefaultInt(&t.SharedMemory.DialTimeoutMS, defaultDialMS)
	setDefaultInt(&t.SharedMemory.CallTimeoutMS, defaultCallMS)
	if t.GRPC.Address == "" {
		t.GRPC.Address = defaultGRPCAddress
	}
	setDefaultInt(&t.GRPC.DialTimeoutMS, defaultDialMS)
	setDefaultInt(&t.GRPC.CallTimeoutMS, defaultCallMS)
	setDefaultInt(&t.GRPC.KeepaliveMS, defaultKeepaliveMS)

	cp := &c.Capture
	if cp.IngestListen == "" {
		cp.IngestListen = defaultIngestListen
	}
	if cp.MITM.Listen == "" {
		cp.MITM.Listen = defaultMITMListen
	}
	// Make every surface's default-on explicit so validation and all call sites
	// see a concrete bool rather than a nil pointer.
	setDefaultBool(&cp.Browser.Enabled, true)
	setDefaultBool(&cp.MCP.Enabled, true)
	setDefaultBool(&cp.BaseURL.Enabled, true)
	setDefaultBool(&cp.MITM.Enabled, true)
}

// Validate enforces required fields and the loopback security invariant.
func (c Config) Validate() error {
	if err := c.Gateway.validate(); err != nil {
		return err
	}
	if err := c.Transport.validate(c.Gateway.MaxBodyBytes); err != nil {
		return err
	}
	return c.Capture.validate(c.Gateway.Listen)
}

// validate checks the capture surfaces: every listener must be loopback, and no
// two enabled listeners (ingest, MITM, base_url gateway) may share an address —
// a silent port clash would make one surface fail to start. gatewayListen is the
// already-validated base_url reverse-proxy address so we can detect a clash with
// it without re-parsing the gateway block.
func (c CaptureConfig) validate(gatewayListen string) error {
	if err := requireLoopbackAddr("capture.ingest_listen", c.IngestListen); err != nil {
		return err
	}
	if err := requireLoopbackAddr("capture.mitm.listen", c.MITM.Listen); err != nil {
		return err
	}

	// Collect the addresses of the surfaces that will actually bind a socket, so
	// a clash is only an error when both clashing surfaces are enabled.
	bound := map[string]string{} // address -> owning surface key
	claim := func(surface, addr string) error {
		if other, ok := bound[addr]; ok {
			return fmt.Errorf("config: capture %s address %q collides with %s (each enabled surface needs its own loopback port)", surface, addr, other)
		}
		bound[addr] = surface
		return nil
	}
	if c.BaseURL.IsEnabled() {
		if err := claim("base_url (gateway.listen)", gatewayListen); err != nil {
			return err
		}
	}
	// The ingest listener is shared by browser/mcp, so it binds when ANY of
	// those cert-free surfaces is enabled.
	if c.Browser.IsEnabled() || c.MCP.IsEnabled() {
		if err := claim("ingest_listen", c.IngestListen); err != nil {
			return err
		}
	}
	if c.MITM.IsEnabled() {
		if err := claim("mitm.listen", c.MITM.Listen); err != nil {
			return err
		}
	}
	return nil
}

// requireLoopbackAddr checks that addr is a host:port whose host is loopback.
func requireLoopbackAddr(key, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: %s %q is not host:port: %w", key, addr, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("config: %s host %q must be loopback (127.0.0.1, ::1, or localhost)", key, host)
	}
	return nil
}

// validate checks the gateway: a valid http(s) upstream, a non-negative body cap,
// and a loopback listen address (S0 must never expose the capture port off-device).
func (g GatewayConfig) validate() error {
	if g.Upstream == "" {
		return fmt.Errorf("config: gateway.upstream is required")
	}
	u, err := url.Parse(g.Upstream)
	if err != nil {
		return fmt.Errorf("config: gateway.upstream %q is not a valid URL: %w", g.Upstream, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("config: gateway.upstream scheme %q must be http or https", u.Scheme)
	}
	if g.MaxBodyBytes < 0 {
		return fmt.Errorf("config: gateway.max_body_bytes must be >= 0")
	}
	if g.MaxBodyBytes > maxAllowedBodyBytes {
		return fmt.Errorf("config: gateway.max_body_bytes (%d) exceeds the %d-byte ceiling", g.MaxBodyBytes, maxAllowedBodyBytes)
	}
	// Negative durations/counts would silently disable the protection they name
	// (net/http treats a negative timeout as no timeout). Reject them so a typo
	// cannot quietly remove a fail-safe.
	for _, f := range []struct {
		name string
		v    int
	}{
		{"gateway.read_header_timeout_ms", g.ReadHeaderTimeoutMS},
		{"gateway.read_timeout_ms", g.ReadTimeoutMS},
		{"gateway.idle_timeout_ms", g.IdleTimeoutMS},
		{"gateway.shutdown_timeout_ms", g.ShutdownTimeoutMS},
		{"gateway.max_conns", g.MaxConns},
		{"gateway.max_inflight", g.MaxInflight},
		{"gateway.upstream_dial_timeout_ms", g.UpstreamDialTimeoutMS},
		{"gateway.upstream_response_header_timeout_ms", g.UpstreamResponseHeaderTimeoutMS},
		{"gateway.upstream_tls_handshake_timeout_ms", g.UpstreamTLSHandshakeTimeoutMS},
	} {
		if f.v < 0 {
			return fmt.Errorf("config: %s must be >= 0", f.name)
		}
	}
	return requireLoopbackAddr("gateway.listen", g.Listen)
}

// isLoopbackHost reports whether host is a loopback name or IP.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (t TransportConfig) validate(maxBody int64) error {
	switch t.Mode {
	case ModeSharedMemory:
		return t.SharedMemory.validate(maxBody)
	case ModeGRPC:
		return t.GRPC.validate()
	default:
		return fmt.Errorf("config: transport.mode %q must be %q or %q", t.Mode, ModeSharedMemory, ModeGRPC)
	}
}

func (s SharedMemoryConfig) validate(maxBody int64) error {
	if s.ArenaPath == "" {
		return fmt.Errorf("config: transport.shared_memory.arena_path is required")
	}
	network, _, err := ParseAddress(s.ControlSocket)
	if err != nil {
		return fmt.Errorf("config: transport.shared_memory.control_socket %q invalid: %w", s.ControlSocket, err)
	}
	if network != "unix" {
		return fmt.Errorf("config: transport.shared_memory.control_socket must be unix:// (got %q)", network)
	}
	if s.Slots <= 0 {
		return fmt.Errorf("config: transport.shared_memory.slots must be > 0")
	}
	if s.SlotBytes < maxBody {
		return fmt.Errorf("config: transport.shared_memory.slot_bytes (%d) must be >= gateway.max_body_bytes (%d), plus envelope headroom", s.SlotBytes, maxBody)
	}
	// Bound the geometry before anything multiplies it. slots*slot_bytes is the
	// size of a single eagerly created mmap; unbounded it can overflow the int64
	// size computation in transport/arena.go (yielding a negative/garbage size) or
	// request an allocation no endpoint device can serve. Each factor is checked
	// first so the product below cannot overflow.
	if s.Slots > maxAllowedSlots {
		return fmt.Errorf("config: transport.shared_memory.slots (%d) exceeds the %d ceiling", s.Slots, maxAllowedSlots)
	}
	if s.SlotBytes > maxAllowedSlotBytes {
		return fmt.Errorf("config: transport.shared_memory.slot_bytes (%d) exceeds the %d-byte ceiling", s.SlotBytes, maxAllowedSlotBytes)
	}
	if total := int64(s.Slots) * (s.SlotBytes + 4); total > maxAllowedArenaBytes {
		return fmt.Errorf("config: transport.shared_memory arena size (slots %d x slot_bytes %d = %d) exceeds the %d-byte ceiling", s.Slots, s.SlotBytes, total, maxAllowedArenaBytes)
	}
	return nil
}

func (g GRPCConfig) validate() error {
	if g.Address == "" {
		return fmt.Errorf("config: transport.grpc.address is required")
	}
	network, address, err := ParseAddress(g.Address)
	if err != nil {
		return fmt.Errorf("config: transport.grpc.address %q invalid: %w", g.Address, err)
	}
	if (g.TLS.CertFile == "") != (g.TLS.KeyFile == "") {
		return fmt.Errorf("config: transport.grpc.tls cert_file and key_file must be set together")
	}
	if network == "tcp" {
		if _, _, err := net.SplitHostPort(address); err != nil {
			return fmt.Errorf("config: transport.grpc.address %q is not host:port: %w", address, err)
		}
		if !g.TLS.Enabled {
			return fmt.Errorf("config: transport.grpc over tcp requires tls.enabled=true")
		}
		if g.TLS.InsecureSkipVerify {
			return fmt.Errorf("config: transport.grpc.tls.insecure_skip_verify must be false for remote")
		}
		if g.AuthTokenEnv == "" {
			// No shared token → the only remaining authenticator is mutual TLS,
			// which requires BOTH a server keypair (cert_file/key_file) AND a
			// client CA (ca_file) so the server can verify client certs. A
			// cert_file without a ca_file yields server-auth only (no client
			// verification) and must NOT be accepted as auth for a remote peer.
			if g.TLS.CertFile == "" || g.TLS.CAFile == "" {
				return fmt.Errorf("config: transport.grpc remote requires auth: set auth_token_env, or full mTLS (tls.ca_file + cert_file + key_file)")
			}
		}
	}
	return nil
}

func ParseAddress(addr string) (network, address string, err error) {
	u, err := url.Parse(addr)
	if err != nil {
		return "", "", err
	}
	switch u.Scheme {
	case "unix":
		p := u.Path
		if u.Host != "" {
			p = u.Host + u.Path
		}
		if p == "" {
			return "", "", fmt.Errorf("unix address has empty path")
		}
		return "unix", p, nil
	case "tcp":
		if u.Host == "" {
			return "", "", fmt.Errorf("tcp address has empty host:port")
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil {
			return "", "", fmt.Errorf("tcp address %q is not host:port: %w", u.Host, err)
		}
		return "tcp", u.Host, nil
	default:
		return "", "", fmt.Errorf("address scheme %q must be unix or tcp", u.Scheme)
	}
}

// Duration accessors keep the *time.Millisecond conversion in one place.

func (g GatewayConfig) ReadHeaderTimeout() time.Duration { return ms(g.ReadHeaderTimeoutMS) }
func (g GatewayConfig) ReadTimeout() time.Duration       { return ms(g.ReadTimeoutMS) }
func (g GatewayConfig) IdleTimeout() time.Duration       { return ms(g.IdleTimeoutMS) }
func (g GatewayConfig) ShutdownTimeout() time.Duration   { return ms(g.ShutdownTimeoutMS) }
func (g GatewayConfig) UpstreamDialTimeout() time.Duration {
	return ms(g.UpstreamDialTimeoutMS)
}
func (g GatewayConfig) UpstreamResponseHeaderTimeout() time.Duration {
	return ms(g.UpstreamResponseHeaderTimeoutMS)
}
func (g GatewayConfig) UpstreamTLSHandshakeTimeout() time.Duration {
	return ms(g.UpstreamTLSHandshakeTimeoutMS)
}

// ms converts a millisecond count from the config file into a time.Duration.
func ms(v int) time.Duration { return time.Duration(v) * time.Millisecond }

// setDefaultInt sets *p to def when it is unset (zero).
func setDefaultInt(p *int, def int) {
	if *p == 0 {
		*p = def
	}
}

// setDefaultInt64 sets *p to def when it is unset (zero).
func setDefaultInt64(p *int64, def int64) {
	if *p == 0 {
		*p = def
	}
}

// setDefaultBool points *p at def when it is unset (nil). A nil *bool is how an
// omitted yaml key reaches here, so this is what makes surfaces "default on"
// while still letting an explicit `enabled: false` win.
func setDefaultBool(p **bool, def bool) {
	if *p == nil {
		*p = &def
	}
}
