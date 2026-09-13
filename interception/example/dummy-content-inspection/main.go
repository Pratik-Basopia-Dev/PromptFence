// Command dummy-content-inspection hosts the throwaway stub engine (the "dummy"
// S1) behind the configured S0<->S1 transport (shared_memory or grpc), so the
// capture host can reach it across a real process boundary. It is an EXAMPLE
// stand-in — a crude fixed rule set — and replaces nothing in S0's decision
// logic; the real detection engine (S1) lives elsewhere.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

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
		fmt.Fprintln(os.Stderr, "s1:", err)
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

	srv, err := transport.Serve(cfg.Transport, engine.NewStub())
	if err != nil {
		return err
	}
	log.Info("s1: serving", zap.String("mode", cfg.Transport.Mode))
	<-stop
	log.Info("s1: shutting down")
	return srv.Close()
}
