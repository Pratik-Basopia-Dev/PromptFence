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

// Transport mode.
const ModeSharedMemory = "shared_memory"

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

	// maxAllowedConcurrency caps transport.shared_memory.max_concurrency. Each
	// unit is a control connection dialed at startup and kept open, on both S0
	// and S1, so this only rejects pathological config — no realistic desktop
	// deployment has 1024 captures in flight.
	maxAllowedConcurrency = 1_024

	// Shared-memory data region: pf_data is a single file-backed mmap created by
	// S0 and read by S2. The ceiling bounds config values so a typo cannot request
	// a mapping far larger than an endpoint device can serve.
	maxAllowedDataSize = 1 << 30 // 1 GiB
	// minDataSize must hold the ring header (192) + one descriptor (64) + 1 byte.
	minDataSize = 257

	defaultDataPath    = "/run/promptfence/pf-data"
	defaultDataSize    = int64(256 << 20) // 256 MiB
	defaultStatusPath  = "/run/promptfence/pf-status"
	defaultDialMS      = 2_000
	defaultCallMS      = 30_000 // includes S2 extraction time
	defaultControlSock = "unix:///run/promptfence/s1-control.sock"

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
}

type SharedMemoryConfig struct {
	ControlSocket string `yaml:"control_socket"`
	DataPath      string `yaml:"data_path"`
	DataSize      int64  `yaml:"data_size"`
	StatusPath    string `yaml:"status_path"`

	// OutputPath is the directory S2 writes extracted text into, one
	// <request_id>.txt per request. S1 reads from here after seeing the
	// request's completion on the status ring. Must match S2's
	// output.directory.
	//
	// Setting it is what wires the S2 -> S1 edge: S1 then waits for S2's
	// completion and evaluates the extracted text. Leaving it empty runs S0
	// and S1 as a transport pair with no extraction in the loop — useful for
	// exercising the transport alone, never correct for a real deployment,
	// and warned about at startup.
	OutputPath string `yaml:"output_path"`

	// MaxConcurrency is how many verdict requests may be in flight to S1 at once.
	// It is the size of S0's control-connection pool, and each connection carries
	// one request at a time — so this is the number of captures (browser tabs,
	// IDEs, MCP clients) that can be evaluated in parallel. A request arriving
	// when all connections are busy waits for one, so setting this below
	// gateway.max_inflight makes the transport a second, narrower queue behind
	// admission control and lets one slow extraction delay unrelated captures.
	//
	// It matters far more with S2 in the loop than without: a connection is held
	// for the whole extraction (seconds for a large PDF), not the microseconds a
	// verdict alone takes. Keep it >= gateway.max_inflight, and give S2 at least
	// this many workers so the parallelism is not simply re-serialized there.
	MaxConcurrency int `yaml:"max_concurrency"`

	AuthTokenEnv  string `yaml:"auth_token_env"`
	DialTimeoutMS int    `yaml:"dial_timeout_ms"`
	CallTimeoutMS int    `yaml:"call_timeout_ms"`
}

func (s SharedMemoryConfig) DialTimeout() time.Duration { return ms(s.DialTimeoutMS) }
func (s SharedMemoryConfig) CallTimeout() time.Duration { return ms(s.CallTimeoutMS) }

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
	if t.SharedMemory.DataPath == "" {
		t.SharedMemory.DataPath = defaultDataPath
	}
	if t.SharedMemory.StatusPath == "" {
		t.SharedMemory.StatusPath = defaultStatusPath
	}
	setDefaultInt64(&t.SharedMemory.DataSize, defaultDataSize)
	setDefaultInt(&t.SharedMemory.DialTimeoutMS, defaultDialMS)
	setDefaultInt(&t.SharedMemory.CallTimeoutMS, defaultCallMS)
	// Defaults to gateway.max_inflight so the transport is never the narrower
	// stage by accident; an explicit value still wins. Guarded because
	// max_inflight itself may be 0 ("unlimited"), which is not a pool size.
	if g.MaxInflight > 0 {
		setDefaultInt(&t.SharedMemory.MaxConcurrency, g.MaxInflight)
	}
	setDefaultInt(&t.SharedMemory.MaxConcurrency, defaultMaxInflight)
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
	if t.Mode != ModeSharedMemory {
		return fmt.Errorf("config: transport.mode %q must be %q", t.Mode, ModeSharedMemory)
	}
	return t.SharedMemory.validate(maxBody)
}

func (s SharedMemoryConfig) validate(_ int64) error {
	if s.DataPath == "" {
		return fmt.Errorf("config: transport.shared_memory.data_path is required")
	}
	network, _, err := ParseAddress(s.ControlSocket)
	if err != nil {
		return fmt.Errorf("config: transport.shared_memory.control_socket %q invalid: %w", s.ControlSocket, err)
	}
	if network != "unix" {
		return fmt.Errorf("config: transport.shared_memory.control_socket must be unix:// (got %q)", network)
	}
	if s.DataSize < minDataSize {
		return fmt.Errorf("config: transport.shared_memory.data_size (%d) must be >= %d", s.DataSize, minDataSize)
	}
	if s.DataSize > maxAllowedDataSize {
		return fmt.Errorf("config: transport.shared_memory.data_size (%d) exceeds the %d-byte ceiling", s.DataSize, maxAllowedDataSize)
	}
	// Every pooled connection is dialed at startup and held for the process
	// lifetime, so an absurd value would burn file descriptors on both sides for
	// nothing. 1 is legal (a deliberately serialized deployment).
	if s.MaxConcurrency < 1 {
		return fmt.Errorf("config: transport.shared_memory.max_concurrency (%d) must be >= 1", s.MaxConcurrency)
	}
	if s.MaxConcurrency > maxAllowedConcurrency {
		return fmt.Errorf("config: transport.shared_memory.max_concurrency (%d) exceeds the ceiling of %d",
			s.MaxConcurrency, maxAllowedConcurrency)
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
	case "pipe":
		// Windows named pipe: pipe://./pipe/pf_ctl → \\.\pipe\pf_ctl
		// URL uses forward slashes; convert to backslashes for Windows API.
		p := u.Path
		if u.Host != "" {
			p = `\\` + u.Host + p
		}
		if p == "" {
			return "", "", fmt.Errorf("pipe address has empty path")
		}
		// Convert forward slashes to backslashes for the Windows named pipe path.
		result := make([]byte, len(p))
		for i := range p {
			if p[i] == '/' {
				result[i] = '\\'
			} else {
				result[i] = p[i]
			}
		}
		return "pipe", string(result), nil
	default:
		return "", "", fmt.Errorf("address scheme %q must be unix, tcp, or pipe", u.Scheme)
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
