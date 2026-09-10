// Package transport hides where S1 lives behind one interface. It supports three
// modes selected by config:
//
//	inprocess  engine embedded in this process (direct call, no serialization)
//	local      separate on-device process over a Unix socket or loopback TCP
//	remote     cloud process over TLS TCP, WAN-tuned (auth, deadlines, retries)
//
// S0 code above the Verdicter interface is transport-agnostic. All failures
// resolve to an error so the caller (the gateway) can fail closed.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// Verdicter is the S0->S1 seam: send an InterceptRequest, get a Verdict.
type Verdicter interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

// New builds the Verdicter for the configured mode. For inprocess mode the
// supplied engine is returned directly; for local/remote it is ignored and a
// network client is built (which also implements io.Closer — callers should
// Close it on shutdown to release pooled connections).
func New(cfg config.Config, engine Verdicter) (Verdicter, error) {
	switch cfg.Transport.Mode {
	case config.ModeInprocess:
		if engine == nil {
			return nil, fmt.Errorf("transport: inprocess mode requires an engine")
		}
		return engine, nil
	case config.ModeLocal:
		return newClient(cfg.Transport.Local, false)
	case config.ModeRemote:
		return newClient(cfg.Transport.Remote, true)
	default:
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Transport.Mode)
	}
}

// newClient constructs a network client from an endpoint config. requireTLS is
// true for remote mode (config validation already guarantees TLS is enabled).
func newClient(e config.EndpointConfig, requireTLS bool) (*Client, error) {
	network, address, err := config.ParseAddress(e.Address)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}

	var tlsConf *tls.Config
	if e.TLS.Enabled {
		tlsConf, err = clientTLS(e.TLS)
		if err != nil {
			return nil, fmt.Errorf("transport: tls: %w", err)
		}
	} else if requireTLS {
		return nil, fmt.Errorf("transport: remote mode requires TLS")
	}

	token := ""
	if e.AuthTokenEnv != "" {
		token = os.Getenv(e.AuthTokenEnv)
	}

	return &Client{
		network:      network,
		address:      address,
		tlsConf:      tlsConf,
		token:        token,
		dialTimeout:  e.DialTimeout(),
		callTimeout:  e.CallTimeout(),
		keepalive:    e.Keepalive(),
		maxFrame:     e.MaxFrameBytes,
		maxAttempts:  e.Retry.MaxAttempts,
		retryBackoff: e.RetryBackoff(),
		pool:         make(chan *conn, e.PoolSize),
	}, nil
}

// clientTLS builds a *tls.Config for the client side: TLS 1.2 floor, optional
// custom trust roots, optional client certificate for mTLS.
func clientTLS(c config.TLSConfig) (*tls.Config, error) {
	conf := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         c.ServerName,
		InsecureSkipVerify: c.InsecureSkipVerify, //nolint:gosec // opt-in, test only
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s contains no certificates", c.CAFile)
		}
		conf.RootCAs = pool
	}
	if c.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load client keypair: %w", err)
		}
		conf.Certificates = []tls.Certificate{cert}
	}
	return conf, nil
}
