// Package config loads and validates promptfence.yaml. One schema across all
// platforms; only path/address values differ per OS. Validation runs at load so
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
	ModeInprocess = "inprocess" // engine embedded in this process
	ModeLocal     = "local"     // separate on-device process (UDS / loopback TCP)
	ModeRemote    = "remote"    // cloud process (TLS TCP)
)

// Defaults. Chosen for low-end devices: modest pools, bounded frames, short
// dials, generous streaming windows.
const (
	defaultListen        = "127.0.0.1:8787"
	defaultMaxBodyBytes  = 8 << 20  // 8 MiB
	defaultMaxFrameBytes = 16 << 20 // 16 MiB (>= body + envelope)

	defaultReadHeaderTimeoutMS   = 10_000
	defaultIdleTimeoutMS         = 120_000
	defaultShutdownTimeoutMS     = 10_000
	defaultUpDialTimeoutMS       = 5_000
	defaultUpRespHeaderTimeoutMS = 30_000
	defaultUpTLSHandshakeMS      = 10_000

	defaultDialTimeoutMS  = 2_000
	defaultCallTimeoutMS  = 5_000
	defaultKeepaliveMS    = 30_000
	defaultPoolSize       = 8
	defaultRetryAttempts  = 2
	defaultRetryBackoffMS = 100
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

// TransportConfig selects and configures the S0->S1 transport.
type TransportConfig struct {
	Mode   string         `yaml:"mode"`
	Local  EndpointConfig `yaml:"local"`
	Remote EndpointConfig `yaml:"remote"`
}

// EndpointConfig describes how to reach a separate-process S1. Shared by the
// local and remote modes; TLS is expected only for remote.
type EndpointConfig struct {
	Address       string      `yaml:"address"` // unix:///path or tcp://host:port
	DialTimeoutMS int         `yaml:"dial_timeout_ms"`
	CallTimeoutMS int         `yaml:"call_timeout_ms"`
	KeepaliveMS   int         `yaml:"keepalive_ms"`
	MaxFrameBytes int64       `yaml:"max_frame_bytes"`
	PoolSize      int         `yaml:"pool_size"`
	AuthTokenEnv  string      `yaml:"auth_token_env"` // env var holding the token; never the token itself
	Retry         RetryConfig `yaml:"retry"`
	TLS           TLSConfig   `yaml:"tls"`
}

// RetryConfig bounds automatic retries of the read-only Evaluate call.
type RetryConfig struct {
	MaxAttempts int `yaml:"max_attempts"`
	BackoffMS   int `yaml:"backoff_ms"`
}

// TLSConfig configures transport encryption. For remote mode TLS is mandatory.
type TLSConfig struct {
	Enabled            bool   `yaml:"enabled"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"` // test only; never in production
	ServerName         string `yaml:"server_name"`
	CAFile             string `yaml:"ca_file"`   // trust roots for verifying the server
	CertFile           string `yaml:"cert_file"` // client cert for mTLS (optional)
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

	if c.Transport.Mode == "" {
		c.Transport.Mode = ModeInprocess
	}
	applyEndpointDefaults(&c.Transport.Local)
	applyEndpointDefaults(&c.Transport.Remote)
}

// applyEndpointDefaults fills one transport endpoint's timeouts, pool, and retry
// fields. Called for both local and remote so their defaults never drift.
func applyEndpointDefaults(e *EndpointConfig) {
	setDefaultInt(&e.DialTimeoutMS, defaultDialTimeoutMS)
	setDefaultInt(&e.CallTimeoutMS, defaultCallTimeoutMS)
	setDefaultInt(&e.KeepaliveMS, defaultKeepaliveMS)
	setDefaultInt64(&e.MaxFrameBytes, defaultMaxFrameBytes)
	setDefaultInt(&e.PoolSize, defaultPoolSize)
	setDefaultInt(&e.Retry.MaxAttempts, defaultRetryAttempts)
	setDefaultInt(&e.Retry.BackoffMS, defaultRetryBackoffMS)
}

// Validate enforces required fields, known enum values, and security invariants.
func (c Config) Validate() error {
	if err := c.Gateway.validate(); err != nil {
		return err
	}
	switch c.Transport.Mode {
	case ModeInprocess:
		// no endpoint needed
	case ModeLocal:
		if err := c.Transport.Local.validate(ModeLocal); err != nil {
			return err
		}
		if err := c.validateFrameFitsBody(ModeLocal, c.Transport.Local); err != nil {
			return err
		}
	case ModeRemote:
		if err := c.Transport.Remote.validate(ModeRemote); err != nil {
			return err
		}
		if err := c.validateFrameFitsBody(ModeRemote, c.Transport.Remote); err != nil {
			return err
		}
	default:
		return fmt.Errorf("config: transport.mode %q must be one of %q, %q, %q",
			c.Transport.Mode, ModeInprocess, ModeLocal, ModeRemote)
	}
	return nil
}

// validateFrameFitsBody rejects a transport frame cap smaller than the gateway
// body cap. Otherwise a request the gateway happily accepts (body <= max_body)
// serializes into a frame the transport refuses, turning a legal request into a
// fail-closed refusal only at call time. The frame must also cover the request
// envelope (spans, metadata), so leave headroom — the defaults give 2x.
func (c Config) validateFrameFitsBody(mode string, e EndpointConfig) error {
	if e.MaxFrameBytes < c.Gateway.MaxBodyBytes {
		return fmt.Errorf("config: transport.%s.max_frame_bytes (%d) must be >= gateway.max_body_bytes (%d), plus envelope headroom",
			mode, e.MaxFrameBytes, c.Gateway.MaxBodyBytes)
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
	host, _, err := net.SplitHostPort(g.Listen)
	if err != nil {
		return fmt.Errorf("config: gateway.listen %q is not host:port: %w", g.Listen, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("config: gateway.listen host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
	}
	return nil
}

// validate checks one transport endpoint for the given mode. It enforces the
// security invariants: remote requires TLS + authentication and forbids
// skip-verify; a local TCP endpoint must stay on loopback.
func (e EndpointConfig) validate(mode string) error {
	if e.Address == "" {
		return fmt.Errorf("config: transport.%s.address is required", mode)
	}
	network, address, err := ParseAddress(e.Address)
	if err != nil {
		return fmt.Errorf("config: transport.%s.address %q invalid: %w", mode, e.Address, err)
	}
	if e.MaxFrameBytes <= 0 {
		return fmt.Errorf("config: transport.%s.max_frame_bytes must be > 0", mode)
	}
	if e.PoolSize <= 0 {
		return fmt.Errorf("config: transport.%s.pool_size must be > 0", mode)
	}
	if e.Retry.MaxAttempts < 1 {
		return fmt.Errorf("config: transport.%s.retry.max_attempts must be >= 1", mode)
	}
	if e.TLS.CertFile != "" && e.TLS.KeyFile == "" || e.TLS.CertFile == "" && e.TLS.KeyFile != "" {
		return fmt.Errorf("config: transport.%s.tls cert_file and key_file must be set together", mode)
	}
	switch mode {
	case ModeRemote:
		if network == "unix" {
			return fmt.Errorf("config: transport.remote.address must be tcp:// (remote S1 is not a local socket)")
		}
		if !e.TLS.Enabled {
			return fmt.Errorf("config: transport.remote.tls.enabled must be true (WAN traffic must be encrypted)")
		}
		if e.TLS.InsecureSkipVerify {
			return fmt.Errorf("config: transport.remote.tls.insecure_skip_verify must be false (the remote server must be authenticated)")
		}
		if e.AuthTokenEnv == "" && e.TLS.CertFile == "" {
			return fmt.Errorf("config: transport.remote requires authentication: set auth_token_env or a client certificate (tls.cert_file/key_file for mTLS)")
		}
	case ModeLocal:
		// A local tcp endpoint must stay on the loopback interface, or prompt
		// bytes would leave the device unencrypted.
		if network == "tcp" {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("config: transport.local.address %q is not host:port: %w", address, err)
			}
			if !isLoopbackHost(host) {
				return fmt.Errorf("config: transport.local.address host %q must be loopback (use remote mode with TLS for off-device S1)", host)
			}
		}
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

// ParseAddress splits an address like "unix:///run/s1.sock" or "tcp://host:port"
// into a net network name and address. It is used by both config validation and
// the transport dialer/listener so they agree on the grammar.
func ParseAddress(addr string) (network, address string, err error) {
	u, err := url.Parse(addr)
	if err != nil {
		return "", "", err
	}
	switch u.Scheme {
	case "unix":
		// unix:///path -> u.Path; unix://host/path is unusual, join defensively.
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

func (e EndpointConfig) DialTimeout() time.Duration  { return ms(e.DialTimeoutMS) }
func (e EndpointConfig) CallTimeout() time.Duration  { return ms(e.CallTimeoutMS) }
func (e EndpointConfig) Keepalive() time.Duration    { return ms(e.KeepaliveMS) }
func (e EndpointConfig) RetryBackoff() time.Duration { return ms(e.Retry.BackoffMS) }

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
