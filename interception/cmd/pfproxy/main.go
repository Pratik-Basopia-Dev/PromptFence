// Command pfproxy runs the S0 HTTPS MITM proxy and optional IDE check service.
// It decrypts TLS for known provider hosts using a local CA, runs the S0→S1
// verdict pipeline, and enforces ALLOW/WARN/REDACT/BLOCK on outbound requests
// before forwarding them to the real upstream. The optional checksvc endpoint
// provides verdict-only JSON responses for IDE pre-send checks. Pair it with a
// running `s1` host and point clients through the proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/promptfence/s0/checksvc"
	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/mitm/ca"
	"github.com/promptfence/s0/mitm/proxy"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

// errStopped signals that a shutdown signal arrived before S1 became reachable,
// so run should exit cleanly rather than report a dial failure.
var errStopped = errors.New("stopped before s1 became reachable")

// s1ConnectBudget bounds how long the proxy waits for S1 to accept a
// connection at startup. A shared-memory dial to a not-yet-created socket fails
// instantly (ENOENT rather than a timeout), so without a retry the proxy and
// S1 would have to be started in a strict order. Retrying makes launch order —
// and the VS Code compound race — irrelevant. A var so tests can shrink it.
var s1ConnectBudget = 30 * time.Second

func main() {
	cfgPath := flag.String("config", "promptfence.yaml", "path to promptfence.yaml")
	listen := flag.String("listen", "127.0.0.1:8080", "proxy listen address (loopback only)")
	caDir := flag.String("ca-dir", defaultCADir(), "CA storage directory")
	checkListen := flag.String("check-listen", "127.0.0.1:8788", "checksvc listen address (empty disables)")
	printCA := flag.Bool("print-ca", false, "print CA cert path and exit")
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

	// Handle -print-ca early, before any network or S1 work
	if *printCA {
		fmt.Println(ca.CertPath(*caDir))
		return
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	args := runArgs{
		cfgPath:     *cfgPath,
		listen:      *listen,
		caDir:       *caDir,
		checkListen: *checkListen,
		logCfg:      logCfg,
		stop:        stop,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}

	if err := run(args); err != nil {
		fmt.Fprintln(os.Stderr, "pfproxy:", err)
		os.Exit(1)
	}
}

// runArgs groups all run() parameters for testability.
type runArgs struct {
	cfgPath     string
	listen      string
	caDir       string
	checkListen string
	logCfg      logger.Config
	stop        <-chan os.Signal
	stdout      io.Writer
	stderr      io.Writer
}

func run(args runArgs) error {
	cfg, err := config.Load(args.cfgPath)
	if err != nil {
		return err
	}
	log, err := logger.Init(args.logCfg)
	if err != nil {
		return err
	}
	defer log.Sync()

	// Validate loopback-only for both listeners
	if !isLoopback(args.listen) {
		return fmt.Errorf("proxy listen address must be loopback (127.0.0.0/8 or ::1), got: %s", args.listen)
	}
	if args.checkListen != "" && !isLoopback(args.checkListen) {
		return fmt.Errorf("check listen address must be loopback (127.0.0.0/8 or ::1), got: %s", args.checkListen)
	}

	// Load CA
	c, err := ca.Load(args.caDir)
	if err != nil {
		return fmt.Errorf("load CA: %w", err)
	}

	// Dial S1 across the configured transport; this is the Verdicter seam.
	// Retry until S1 is accepting so the two processes can start in any order.
	client, err := dialS1(cfg.Transport, log, args.stop)
	if err != nil {
		if errors.Is(err, errStopped) {
			return nil // interrupted while waiting for S1; clean exit
		}
		return fmt.Errorf("dial s1: %w", err)
	}
	defer client.Close()

	// Build proxy
	proxyOpts := proxy.Options{
		MaxBodyBytes:                  cfg.Gateway.MaxBodyBytes,
		Logger:                        log,
		UpstreamDialTimeout:           cfg.Gateway.UpstreamDialTimeout(),
		UpstreamResponseHeaderTimeout: cfg.Gateway.UpstreamResponseHeaderTimeout(),
		UpstreamTLSHandshakeTimeout:   cfg.Gateway.UpstreamTLSHandshakeTimeout(),
	}
	p, err := proxy.New(c, client, proxyOpts)
	if err != nil {
		return fmt.Errorf("build proxy: %w", err)
	}

	proxySrv := &http.Server{
		Addr:              args.listen,
		Handler:           p,
		ReadHeaderTimeout: cfg.Gateway.ReadHeaderTimeout(),
		IdleTimeout:       cfg.Gateway.IdleTimeout(),
	}

	// Build optional checksvc
	var checkSrv *http.Server
	if args.checkListen != "" {
		checkHandler := checksvc.New(client, checksvc.Options{
			MaxBodyBytes: cfg.Gateway.MaxBodyBytes,
			Logger:       log,
		})
		checkSrv = &http.Server{
			Addr:              args.checkListen,
			Handler:           checkHandler,
			ReadHeaderTimeout: cfg.Gateway.ReadHeaderTimeout(),
			IdleTimeout:       cfg.Gateway.IdleTimeout(),
		}
	}

	// Serve both in the background so a signal can trigger graceful shutdown
	proxyErr := make(chan error, 1)
	go func() {
		log.Info("pfproxy: proxy listening",
			zap.String("listen", args.listen),
			zap.String("transport", cfg.Transport.Mode))
		if err := proxySrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			proxyErr <- err
			return
		}
		proxyErr <- nil
	}()

	checkErr := make(chan error, 1)
	if checkSrv != nil {
		go func() {
			log.Info("pfproxy: checksvc listening", zap.String("listen", args.checkListen))
			if err := checkSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				checkErr <- err
				return
			}
			checkErr <- nil
		}()
	}
	// Note: if checkSrv is nil, checkErr is never closed or written to,
	// so it will block forever (which is correct: we only care about stop)

	// Wait for first error or signal
	select {
	case err := <-proxyErr:
		if checkSrv != nil {
			_ = checkSrv.Close()
		}
		return err
	case err := <-checkErr:
		_ = proxySrv.Close()
		return err
	case <-args.stop:
		log.Info("pfproxy: shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), cfg.Gateway.ShutdownTimeout())
		defer cancel()
		_ = proxySrv.Shutdown(ctx)
		if checkSrv != nil {
			_ = checkSrv.Shutdown(ctx)
		}
		// Collect any lingering errors
		if err := <-proxyErr; err != nil {
			return err
		}
		if checkSrv != nil {
			if err := <-checkErr; err != nil {
				return err
			}
		}
		return nil
	}
}

// dialS1 builds the transport client, retrying while S1 is not yet accepting so
// the proxy and S1 can start in any order. It returns the last dial error if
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
			log.Info("pfproxy: waiting for s1 to accept", zap.String("mode", tc.Mode))
		}
		select {
		case <-stop:
			return nil, errStopped
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// isLoopback reports whether hostport is a loopback address (127.0.0.0/8 or ::1).
func isLoopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		// No port or malformed; try as host directly
		host = hostport
	}
	// SplitHostPort handles [::1]:port correctly, but we may also get bare ::1
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// defaultCADir returns the OS-appropriate default directory for CA storage.
// It uses os.UserConfigDir as the portable primary (which already consults
// %AppData% on Windows and $XDG_CONFIG_HOME/$HOME on Unix), appending
// "promptfence/ca". If that cannot be resolved it falls back to the working
// directory so the proxy still runs.
func defaultCADir() string {
	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		return filepath.Join(configDir, "promptfence", "ca")
	}
	return filepath.Join(".", "promptfence", "ca")
}
