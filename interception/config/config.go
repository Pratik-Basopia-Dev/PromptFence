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
	defaultIdleTimeoutMS         = 120_000
	defaultShutdownTimeoutMS     = 10_000
	defaultUpDialTimeoutMS       = 5_000
	defaultUpRespHeaderTimeoutMS = 30_000
	defaultUpTLSHandshakeMS      = 10_000

	defaultSlots        = 8
	defaultSlotBytes    = 16 << 20 // 16 MiB (>= default body + envelope)
	defaultDialMS       = 2_000
	defaultCallMS       = 5_000
	defaultKeepaliveMS  = 30_000
	defaultControlSock  = "unix:///run/promptfence/s1-control.sock"
	defaultArenaPath    = "/run/promptfence/s1-arena"
	defaultGRPCAddress  = "unix:///run/promptfence/s1.sock"
)

// Config is the whole configuration tree.
type Config struct {
	Gateway   GatewayConfig   `yaml:"gateway"`
	Transport TransportConfig `yaml:"transport"`
}

// GatewayConfig configures the loopback capture gateway and its upstream client.
type GatewayConfig struct {
	Listen       string `yaml:"listen"`
	Upstream     string `yaml:"upstream"`
	MaxBodyBytes int64  `yaml:"max_body_bytes"`

	ReadHeaderTimeoutMS int `yaml:"read_header_timeout_ms"`
	IdleTimeoutMS       int `yaml:"idle_timeout_ms"`
	ShutdownTimeoutMS   int `yaml:"shutdown_timeout_ms"`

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
	setDefaultInt(&g.IdleTimeoutMS, defaultIdleTimeoutMS)
	setDefaultInt(&g.ShutdownTimeoutMS, defaultShutdownTimeoutMS)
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
}

// Validate enforces required fields and the loopback security invariant.
func (c Config) Validate() error {
	if err := c.Gateway.validate(); err != nil {
		return err
	}
	return c.Transport.validate(c.Gateway.MaxBodyBytes)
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
	host, _, err := net.SplitHostPort(g.Listen)
	if err != nil {
		return fmt.Errorf("config: gateway.listen %q is not host:port: %w", g.Listen, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("config: gateway.listen host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
	}
	return nil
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
