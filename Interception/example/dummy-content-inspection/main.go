// Command dummy-content-inspection hosts the throwaway stub engine (the "dummy"
// S1) behind the configured S0<->S1 transport (shared_memory or grpc), so the
// capture host can reach it across a real process boundary. It is an EXAMPLE
// stand-in — a crude fixed rule set — and replaces nothing in S0's decision
// logic; the real detection engine (S1) lives elsewhere.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

func main() { os.Exit(s1main(os.Args[1:], os.Stderr)) }

// s1main is the real entry point, split from main() for testability: it parses
// its argv with a local FlagSet and returns an exit code (0 ok, 1 run error, 2
// flag-parse error) rather than calling os.Exit itself.
func s1main(argv []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("dummy-content-inspection", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "promptfence.yaml", "path to promptfence.yaml")
	logCfg := logger.DefaultConfig()
	fs.StringVar(&logCfg.Level, "log-level", logCfg.Level, "log level: debug|info|warn|error")
	fs.StringVar(&logCfg.FilePath, "log-file", logCfg.FilePath, "log file path (empty = stderr)")
	format := fs.String("log-format", "json", "log format: json|console")
	fs.IntVar(&logCfg.MaxSizeMB, "log-max-size-mb", logCfg.MaxSizeMB, "rotate at size (MB)")
	fs.IntVar(&logCfg.MaxBackups, "log-max-backups", logCfg.MaxBackups, "rotated files to keep")
	fs.IntVar(&logCfg.MaxAgeDays, "log-max-age-days", logCfg.MaxAgeDays, "days to keep rotated files")
	fs.BoolVar(&logCfg.Compress, "log-compress", logCfg.Compress, "gzip rotated files")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	logCfg.Development = (*format == "console")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)
	if err := run(*cfgPath, logCfg, stop); err != nil {
		fmt.Fprintln(stderr, "s1:", err)
		return 1
	}
	return 0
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

	srv, err := transport.Serve(cfg.Transport, cfg.Gateway.MaxBodyBytes, engine.NewStub())
	if err != nil {
		return err
	}
	log.Info("s1: serving", zap.String("mode", cfg.Transport.Mode))
	<-stop
	log.Info("s1: shutting down")
	return srv.Close()
}
