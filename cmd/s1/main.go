// Command s1 is a standalone stub of the S1 detection engine. It hosts the
// (throwaway) engine behind the real S0<->S1 transport so the local and remote
// modes can be exercised end-to-end. Real detection is a separate component;
// this binary exists to make the transport testable and demoable.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/transport"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(os.Args[1:], logger); err != nil {
		logger.Error("s1: fatal", "err", err)
		os.Exit(1)
	}
}

func run(args []string, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runContext(ctx, args, logger)
}

func runContext(ctx context.Context, args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("s1", flag.ContinueOnError)
	address := fs.String("address", "unix:///tmp/promptfence-s1.sock", "listen address (unix:///path or tcp://host:port)")
	authEnv := fs.String("auth-token-env", "", "env var holding the required auth token (empty = no auth)")
	tlsCert := fs.String("tls-cert", "", "server certificate file (enables TLS)")
	tlsKey := fs.String("tls-key", "", "server key file")
	clientCA := fs.String("tls-client-ca", "", "CA file to require+verify client certs (mTLS)")
	maxFrame := fs.Int64("max-frame-bytes", 16<<20, "hard receive bound per frame")
	maxConns := fs.Int("max-conns", 256, "max concurrent connections")
	idleMS := fs.Int("idle-ms", 120_000, "per-connection read idle timeout (ms)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	network, addr, err := config.ParseAddress(*address)
	if err != nil {
		return fmt.Errorf("address: %w", err)
	}

	tlsConf, err := serverTLS(*tlsCert, *tlsKey, *clientCA)
	if err != nil {
		return err
	}

	opts := transport.ServerOptions{
		Token:         os.Getenv(*authEnv), // os.Getenv("") == "" => no auth
		MaxFrameBytes: *maxFrame,
		IdleTimeout:   time.Duration(*idleMS) * time.Millisecond,
		MaxConns:      *maxConns,
		TLSConfig:     tlsConf,
		Logger:        logger,
	}

	srv, err := transport.Listen(network, addr, engine.NewStub(), opts)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve() }()
	logger.Info("s1: listening", "network", network, "address", addr, "tls", tlsConf != nil)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("s1: shutting down")
		return srv.Close()
	}
}

// serverTLS builds the server-side *tls.Config. Supplying a client CA switches
// on mutual TLS (client certificates required and verified).
func serverTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		if clientCAFile != "" {
			return nil, fmt.Errorf("tls: tls-client-ca requires tls-cert and tls-key")
		}
		return nil, nil // plaintext (local mode)
	}
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("tls: tls-cert and tls-key must be set together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("tls: load keypair: %w", err)
	}
	conf := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if clientCAFile != "" {
		pem, err := os.ReadFile(clientCAFile)
		if err != nil {
			return nil, fmt.Errorf("tls: read client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls: client CA %s has no certificates", clientCAFile)
		}
		conf.ClientCAs = pool
		conf.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return conf, nil
}
