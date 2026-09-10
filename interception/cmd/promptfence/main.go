// Command promptfence runs the S0 loopback gateway. It loads config, wires the
// engine/transport/gateway, serves on the configured loopback address, and shuts
// down gracefully on SIGINT/SIGTERM.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

// logFlags collects the logging-related command-line flags. Logging config is
// kept out of the business config (config.yaml) and driven entirely by flags so
// the log destination/rotation can be tuned per invocation without touching the
// policy/transport config.
type logFlags struct {
	level      *string
	file       *string
	format     *string
	maxSizeMB  *int
	maxBackups *int
	maxAge     *int
	compress   *bool
}

// registerFlags defines every command-line flag on fs and returns handles to the
// parsed values. It is shared by main (which builds the logger) and buildServer
// (which loads the config), so both agree on the flag set.
func registerFlags(fs *flag.FlagSet) (configPath *string, lf *logFlags) {
	configPath = fs.String("config", "promptfence.yaml", "path to config file")
	lf = &logFlags{
		level:      fs.String("log-level", "info", "log level: debug, info, warn, error"),
		file:       fs.String("log-file", "", "log file path (empty = stderr)"),
		format:     fs.String("log-format", "json", "log format: json or console"),
		maxSizeMB:  fs.Int("log-max-size-mb", 100, "rotate the log after this many MiB"),
		maxBackups: fs.Int("log-max-backups", 5, "number of rotated log files to keep"),
		maxAge:     fs.Int("log-max-age-days", 30, "days to keep rotated log files"),
		compress:   fs.Bool("log-compress", true, "gzip rotated log files"),
	}
	return configPath, lf
}

// config maps the logging flags onto a logger.Config.
func (lf *logFlags) config() logger.Config {
	return logger.Config{
		Level:       *lf.level,
		FilePath:    *lf.file,
		Development: *lf.format == "console",
		MaxSizeMB:   *lf.maxSizeMB,
		MaxBackups:  *lf.maxBackups,
		MaxAgeDays:  *lf.maxAge,
		Compress:    *lf.compress,
	}
}

// main is the process entry point: it builds the logger from flags and exits
// non-zero if run fails.
func main() {
	// Parse only to build the logger; flag errors are surfaced (with usage) by
	// buildServer's own parse below.
	fs := flag.NewFlagSet("promptfence", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	_, lf := registerFlags(fs)
	_ = fs.Parse(os.Args[1:])

	log, err := logger.Init(lf.config())
	if err != nil {
		fmt.Fprintf(os.Stderr, "promptfence: logger init: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = log.Sync() }()

	if err := run(os.Args[1:], log); err != nil {
		log.Error("promptfence: fatal", zap.Error(err))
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

// runContext builds and serves the gateway until ctx is cancelled or the server
// exits. It is the testable core of run.
func runContext(ctx context.Context, args []string, log *logger.Logger) error {
	srv, closer, cfg, err := buildServer(args, log)
	if err != nil {
		return err
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	log.Info("promptfence: gateway listening",
		zap.String("addr", cfg.Gateway.Listen),
		zap.String("upstream", cfg.Gateway.Upstream),
		zap.String("mode", string(cfg.Transport.Mode)))

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
		log.Info("promptfence: shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), cfg.Gateway.ShutdownTimeout())
		defer cancel()
		return srv.Shutdown(sctx)
	}
}

// buildServer parses flags, loads config, and wires engine -> transport ->
// gateway into an http.Server. It returns an io.Closer for the transport (nil in
// inprocess mode) so run can release pooled connections on shutdown.
func buildServer(args []string, log *logger.Logger) (*http.Server, io.Closer, config.Config, error) {
	fs := flag.NewFlagSet("promptfence", flag.ContinueOnError)
	configPath, _ := registerFlags(fs)
	if err := fs.Parse(args); err != nil {
		return nil, nil, config.Config{}, err
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return nil, nil, config.Config{}, err
	}

	v, err := transport.New(cfg, engine.NewStub())
	if err != nil {
		return nil, nil, config.Config{}, err
	}
	var closer io.Closer
	if c, ok := v.(io.Closer); ok {
		closer = c
	}

	gw, err := gateway.New(cfg.Gateway, v, gateway.WithLogger(log))
	if err != nil {
		if closer != nil {
			_ = closer.Close()
		}
		return nil, nil, config.Config{}, err
	}

	srv := &http.Server{
		Addr:              cfg.Gateway.Listen,
		Handler:           gw,
		ReadHeaderTimeout: cfg.Gateway.ReadHeaderTimeout(),
		IdleTimeout:       cfg.Gateway.IdleTimeout(),
		// No WriteTimeout: streamed AI responses may run long; the upstream
		// client bounds connection setup instead.
	}
	return srv, closer, cfg, nil
}
