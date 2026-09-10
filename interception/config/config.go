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
)

// Config is the whole configuration tree.
type Config struct {
	Gateway GatewayConfig `yaml:"gateway"`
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
}

// Validate enforces required fields and the loopback security invariant.
func (c Config) Validate() error {
	return c.Gateway.validate()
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
