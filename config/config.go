// Package config loads and validates promptfence.yaml. One schema across all
// platforms; only path values differ per OS. Validation runs at load so the
// process fails fast at startup, never mid-request.
package config

import (
	"fmt"
	"net"
	"os"

	"gopkg.in/yaml.v3"
)

const (
	ModeLocal = "local"
	ModeGRPC  = "grpc"

	defaultListen       = "127.0.0.1:8787"
	defaultMaxBodyBytes = 8 << 20 // 8 MiB
)

type Config struct {
	Gateway   GatewayConfig   `yaml:"gateway"`
	Transport TransportConfig `yaml:"transport"`
}

type GatewayConfig struct {
	Listen       string `yaml:"listen"`
	Upstream     string `yaml:"upstream"`
	MaxBodyBytes int64  `yaml:"max_body_bytes"`
}

type TransportConfig struct {
	Mode  string      `yaml:"mode"`
	Local LocalConfig `yaml:"local"`
	GRPC  GRPCConfig  `yaml:"grpc"`
}

type LocalConfig struct {
	Endpoint    string `yaml:"endpoint"`      // P2: UDS path / pipe name
	ShmMaxBytes int64  `yaml:"shm_max_bytes"` // P2: inline-vs-shm threshold
}

type GRPCConfig struct {
	Endpoint     string      `yaml:"endpoint"`
	TLS          bool        `yaml:"tls"`
	AuthTokenEnv string      `yaml:"auth_token_env"`
	TimeoutMS    int         `yaml:"timeout_ms"`
	KeepaliveMS  int         `yaml:"keepalive_ms"`
	MaxRecvBytes int64       `yaml:"max_recv_bytes"`
	Retry        RetryConfig `yaml:"retry"`
	Compression  string      `yaml:"compression"`
}

type RetryConfig struct {
	MaxAttempts int `yaml:"max_attempts"`
	BackoffMS   int `yaml:"backoff_ms"`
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

func (c *Config) applyDefaults() {
	if c.Gateway.Listen == "" {
		c.Gateway.Listen = defaultListen
	}
	if c.Gateway.MaxBodyBytes == 0 {
		c.Gateway.MaxBodyBytes = defaultMaxBodyBytes
	}
}

// Validate enforces required fields and known enum values.
func (c Config) Validate() error {
	if c.Gateway.Upstream == "" {
		return fmt.Errorf("config: gateway.upstream is required")
	}
	switch c.Transport.Mode {
	case ModeLocal, ModeGRPC:
	default:
		return fmt.Errorf("config: transport.mode %q must be %q or %q", c.Transport.Mode, ModeLocal, ModeGRPC)
	}
	if c.Gateway.MaxBodyBytes < 0 {
		return fmt.Errorf("config: gateway.max_body_bytes must be >= 0")
	}
	host, _, err := net.SplitHostPort(c.Gateway.Listen)
	if err != nil {
		return fmt.Errorf("config: gateway.listen %q is not host:port: %w", c.Gateway.Listen, err)
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("config: gateway.listen host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
		}
	}
	return nil
}
