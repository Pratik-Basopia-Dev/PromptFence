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
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/transport"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(os.Args[1:], logger); err != nil {
		logger.Error("promptfence: fatal", "err", err)
		os.Exit(1)
	}
}

// run wires signal handling and delegates to runContext, blocking until the
// server stops or a shutdown signal arrives.
func run(args []string, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runContext(ctx, args, logger)
}

// runContext builds and serves the gateway until ctx is cancelled or the server
// exits. It is the testable core of run.
func runContext(ctx context.Context, args []string, logger *slog.Logger) error {
	srv, closer, cfg, err := buildServer(args, logger)
	if err != nil {
		return err
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	logger.Info("promptfence: gateway listening",
		"addr", cfg.Gateway.Listen, "upstream", cfg.Gateway.Upstream, "mode", cfg.Transport.Mode)

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
		logger.Info("promptfence: shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), cfg.Gateway.ShutdownTimeout())
		defer cancel()
		return srv.Shutdown(sctx)
	}
}

// buildServer parses flags, loads config, and wires engine -> transport ->
// gateway into an http.Server. It returns an io.Closer for the transport (nil in
// inprocess mode) so run can release pooled connections on shutdown.
func buildServer(args []string, logger *slog.Logger) (*http.Server, io.Closer, config.Config, error) {
	fs := flag.NewFlagSet("promptfence", flag.ContinueOnError)
	configPath := fs.String("config", "promptfence.yaml", "path to config file")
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

	gw, err := gateway.New(cfg.Gateway, v, gateway.WithLogger(logger))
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
