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
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

// flags holds handles to every parsed command-line flag. Logging is configured
// by flags (kept separate from the transport/server settings) so the log
// destination and rotation can be tuned per invocation.
type flags struct {
	address   *string
	authEnv   *string
	tlsCert   *string
	tlsKey    *string
	clientCA  *string
	maxFrame  *int64
	maxConns  *int
	idleMS    *int
	logLevel  *string
	logFile   *string
	logFormat *string
	logMaxMB  *int
	logMaxBak *int
	logMaxAge *int
	logGz     *bool
}

// registerFlags defines every flag on fs. Shared by main (builds the logger) and
// runContext (loads the server settings) so both agree on the flag set.
func registerFlags(fs *flag.FlagSet) *flags {
	return &flags{
		address:   fs.String("address", "unix:///tmp/promptfence-s1.sock", "listen address (unix:///path or tcp://host:port)"),
		authEnv:   fs.String("auth-token-env", "", "env var holding the required auth token (empty = no auth)"),
		tlsCert:   fs.String("tls-cert", "", "server certificate file (enables TLS)"),
		tlsKey:    fs.String("tls-key", "", "server key file"),
		clientCA:  fs.String("tls-client-ca", "", "CA file to require+verify client certs (mTLS)"),
		maxFrame:  fs.Int64("max-frame-bytes", 16<<20, "hard receive bound per frame"),
		maxConns:  fs.Int("max-conns", 256, "max concurrent connections"),
		idleMS:    fs.Int("idle-ms", 120_000, "per-connection read idle timeout (ms)"),
		logLevel:  fs.String("log-level", "info", "log level: debug, info, warn, error"),
		logFile:   fs.String("log-file", "", "log file path (empty = stderr)"),
		logFormat: fs.String("log-format", "json", "log format: json or console"),
		logMaxMB:  fs.Int("log-max-size-mb", 100, "rotate the log after this many MiB"),
		logMaxBak: fs.Int("log-max-backups", 5, "number of rotated log files to keep"),
		logMaxAge: fs.Int("log-max-age-days", 30, "days to keep rotated log files"),
		logGz:     fs.Bool("log-compress", true, "gzip rotated log files"),
	}
}

// loggerConfig maps the logging flags onto a logger.Config.
func (f *flags) loggerConfig() logger.Config {
	return logger.Config{
		Level:       *f.logLevel,
		FilePath:    *f.logFile,
		Development: *f.logFormat == "console",
		MaxSizeMB:   *f.logMaxMB,
		MaxBackups:  *f.logMaxBak,
		MaxAgeDays:  *f.logMaxAge,
		Compress:    *f.logGz,
	}
}

// main is the process entry point: it builds the logger from flags and exits
// non-zero if run fails.
func main() {
	// Parse only to build the logger; flag errors are surfaced by runContext.
	fs := flag.NewFlagSet("s1", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := registerFlags(fs)
	_ = fs.Parse(os.Args[1:])

	log, err := logger.Init(f.loggerConfig())
	if err != nil {
		fmt.Fprintf(os.Stderr, "s1: logger init: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = log.Sync() }()

	if err := run(os.Args[1:], log); err != nil {
		log.Error("s1: fatal", zap.Error(err))
		_ = log.Sync() // defers do not run after os.Exit
		os.Exit(1)
	}
}

// run wires signal handling and delegates to runContext, blocking until the
// server stops or a shutdown signal arrives.
func run(args []string, log *logger.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runContext(ctx, args, log)
}

// runContext parses flags, builds the TLS config, and serves the stub engine over
// the transport until ctx is cancelled. It is the testable core of run.
func runContext(ctx context.Context, args []string, log *logger.Logger) error {
	fs := flag.NewFlagSet("s1", flag.ContinueOnError)
	f := registerFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	network, addr, err := config.ParseAddress(*f.address)
	if err != nil {
		return fmt.Errorf("address: %w", err)
	}

	tlsConf, err := serverTLS(*f.tlsCert, *f.tlsKey, *f.clientCA)
	if err != nil {
		return err
	}

	opts := transport.ServerOptions{
		Token:         os.Getenv(*f.authEnv), // os.Getenv("") == "" => no auth
		MaxFrameBytes: *f.maxFrame,
		IdleTimeout:   time.Duration(*f.idleMS) * time.Millisecond,
		MaxConns:      *f.maxConns,
		TLSConfig:     tlsConf,
		Logger:        log,
	}

	srv, err := transport.Listen(network, addr, engine.NewStub(), opts)
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve() }()
	log.Info("s1: listening",
		zap.String("network", network), zap.String("address", addr), zap.Bool("tls", tlsConf != nil))

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info("s1: shutting down")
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
