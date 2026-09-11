// Command gateway runs the S0 loopback capture gateway as a standalone process:
// it listens on the configured loopback port, dials S1 over the configured
// transport (shared_memory or grpc), and enforces ALLOW/WARN/REDACT/BLOCK on the
// outbound request before forwarding it to the real upstream. Pair it with a
// running `s1` host and point a client (curl) at gateway.listen.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

// errStopped signals that a shutdown signal arrived before S1 became reachable,
// so run should exit cleanly rather than report a dial failure.
var errStopped = errors.New("stopped before s1 became reachable")

// s1ConnectBudget bounds how long the gateway waits for S1 to accept a
// connection at startup. A shared-memory dial to a not-yet-created socket fails
// instantly (ENOENT rather than a timeout), so without a retry the gateway and
// S1 would have to be started in a strict order. Retrying makes launch order —
// and the VS Code compound race — irrelevant. A var so tests can shrink it.
var s1ConnectBudget = 30 * time.Second

func main() {
	cfgPath := flag.String("config", "promptfence.yaml", "path to promptfence.yaml")
	logCfg := logger.DefaultConfig()
	flag.StringVar(&logCfg.Level, "log-level", logCfg.Level, "log level: debug|info|warn|error")
	flag.StringVar(&logCfg.FilePath, "log-file", logCfg.FilePath, "log file path (empty = stderr)")
	format := flag.String("log-format", "json", "log format: json|console")
	flag.IntVar(&logCfg.MaxSizeMB, "log-max-size-mb", logCfg.MaxSizeMB, "rotate at size (MB)")
	flag.IntVar(&logCfg.MaxBackups, "log-max-backups", logCfg.MaxBackups, "rotated files to keep")
	flag.IntVar(&logCfg.MaxAgeDays, "log-max-age-days", logCfg.MaxAgeDays, "days to keep rotated files")
	flag.BoolVar(&logCfg.Compress, "log-compress", logCfg.Compress, "gzip rotated files")
	flag.Parse()
	logCfg.Development = (*format == "console")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	if err := run(*cfgPath, logCfg, stop); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

func run(cfgPath string, logCfg logger.Config, stop <-chan os.Signal) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log, err := logger.Init(logCfg)
	if err != nil {
		return err
	}
	defer log.Sync()

	// Dial S1 across the configured transport; this is the Verdicter seam.
	// Retry until S1 is accepting so the two processes can start in any order.
	client, err := dialS1(cfg.Transport, log, stop)
	if err != nil {
		if errors.Is(err, errStopped) {
			return nil // interrupted while waiting for S1; clean exit
		}
		return fmt.Errorf("dial s1: %w", err)
	}
	defer client.Close()

	gw, err := gateway.New(cfg.Gateway, client, gateway.WithLogger(log))
	if err != nil {
		return fmt.Errorf("build gateway: %w", err)
	}

	srv := &http.Server{
		Addr:              cfg.Gateway.Listen,
		Handler:           gw,
		ReadHeaderTimeout: cfg.Gateway.ReadHeaderTimeout(),
		IdleTimeout:       cfg.Gateway.IdleTimeout(),
	}

	// Serve in the background so a signal can trigger a graceful shutdown.
	serveErr := make(chan error, 1)
	go func() {
		log.Info("gateway: listening",
			zap.String("listen", cfg.Gateway.Listen),
			zap.String("upstream", cfg.Gateway.Upstream),
			zap.String("transport", cfg.Transport.Mode))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	select {
	case err := <-serveErr:
		return err
	case <-stop:
		log.Info("gateway: shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), cfg.Gateway.ShutdownTimeout())
		defer cancel()
		return srv.Shutdown(ctx)
	}
}

// dialS1 builds the transport client, retrying while S1 is not yet accepting so
// the gateway and S1 can start in any order. It returns the last dial error if
// S1 never comes up within s1ConnectBudget, or errStopped if a shutdown signal
// arrives on stop while it is still waiting.
func dialS1(tc config.TransportConfig, log *logger.Logger, stop <-chan os.Signal) (transport.Client, error) {
	deadline := time.Now().Add(s1ConnectBudget)
	for attempt := 1; ; attempt++ {
		client, err := transport.NewClient(tc)
		if err == nil {
			return client, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		if attempt == 1 {
			log.Info("gateway: waiting for s1 to accept", zap.String("mode", tc.Mode))
		}
		select {
		case <-stop:
			return nil, errStopped
		case <-time.After(200 * time.Millisecond):
		}
	}
}
