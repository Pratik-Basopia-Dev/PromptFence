// Command pfcapture is the unified S0 capture host. It starts only the capture
// surfaces enabled in promptfence.yaml (capture.*), all bound to loopback, and
// runs each behind the same S0→S1 verdict pipeline enforcing ALLOW/WARN/REDACT/
// BLOCK:
//
//   - base_url        -> reverse-proxy gateway (config.gateway.listen)
//   - browser/mcp     -> shared cert-free ingest endpoint (capture.ingest_listen)
//   - mitm            -> scoped HTTPS MITM proxy (capture.mitm.listen; needs a CA)
//
// A disabled surface binds no socket. Pair pfcapture with a running `s1` host.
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
	"github.com/promptfence/s0/internal/inflight"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/surfaces/gateway"
	"github.com/promptfence/s0/surfaces/mitm/ca"
	"github.com/promptfence/s0/surfaces/mitm/proxy"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
	"golang.org/x/net/netutil"
)

// errStopped signals a shutdown arrived before S1 became reachable, so run
// should exit cleanly rather than report a dial failure.
var errStopped = errors.New("stopped before s1 became reachable")

// s1ConnectBudget bounds how long pfcapture waits for S1 to accept at startup,
// so the two processes can start in any order. A var so tests can shrink it.
var s1ConnectBudget = 30 * time.Second

func main() { os.Exit(pfmain(os.Args[1:], os.Stdout, os.Stderr)) }

// pfmain is the real entry point, split from main() for testability: it takes
// its argv and output streams explicitly and returns a process exit code (0 ok,
// 1 run error, 2 flag-parse error) instead of calling os.Exit itself. It uses a
// local FlagSet so it can be invoked repeatedly from tests without global state.
func pfmain(argv []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pfcapture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "promptfence.yaml", "path to promptfence.yaml")
	caDir := fs.String("ca-dir", defaultCADir(), "CA storage directory (MITM surface)")
	printCA := fs.Bool("print-ca", false, "print CA cert path and exit")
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

	if *printCA {
		fmt.Fprintln(stdout, ca.CertPath(*caDir))
		return 0
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)

	args := runArgs{
		cfgPath: *cfgPath,
		caDir:   *caDir,
		logCfg:  logCfg,
		stop:    stop,
		stderr:  stderr,
	}
	if err := run(args); err != nil {
		fmt.Fprintln(stderr, "pfcapture:", err)
		return 1
	}
	return 0
}

// runArgs groups run() parameters for testability.
type runArgs struct {
	cfgPath string
	caDir   string
	logCfg  logger.Config
	stop    <-chan os.Signal
	stderr  io.Writer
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

	// The effective configuration, once, at startup. Every incident triage starts
	// with "what was this endpoint actually running?" — a question the config file
	// on the machine cannot answer, because defaults fill in whatever it omits.
	//
	// At info, not debug: it costs one record per process lifetime, and putting it
	// behind a flag would mean the first triage step is always "restart it with
	// -log-level debug and reproduce", which is exactly what you cannot do with an
	// incident that already happened. Values only: no secrets (auth tokens are
	// read from env vars whose *names* are all that appear here).
	log.Info("pfcapture: effective config",
		zap.String("config_path", args.cfgPath),
		zap.String("transport_mode", cfg.Transport.Mode),
		zap.String("shm_data_path", cfg.Transport.SharedMemory.DataPath),
		zap.Int64("shm_data_size", cfg.Transport.SharedMemory.DataSize),
		zap.String("shm_status_path", cfg.Transport.SharedMemory.StatusPath),
		zap.String("shm_control_socket", cfg.Transport.SharedMemory.ControlSocket),
		zap.Int("dial_timeout_ms", cfg.Transport.SharedMemory.DialTimeoutMS),
		zap.Int("call_timeout_ms", cfg.Transport.SharedMemory.CallTimeoutMS),
		zap.Int64("max_body_bytes", cfg.Gateway.MaxBodyBytes),
		zap.Int("max_inflight", cfg.Gateway.MaxInflight),
		zap.Int("max_conns", cfg.Gateway.MaxConns),
		zap.Bool("capture_browser", cfg.Capture.Browser.IsEnabled()),
		zap.Bool("capture_mcp", cfg.Capture.MCP.IsEnabled()),
		zap.Bool("capture_base_url", cfg.Capture.BaseURL.IsEnabled()),
		zap.Bool("capture_mitm", cfg.Capture.MITM.IsEnabled()),
		zap.String("log_file", args.logCfg.FilePath),
		zap.String("log_level", args.logCfg.Level),
	)

	// Dial S1 once; every surface shares the one verdict client. Retry so
	// pfcapture and S1 can start in any order.
	client, err := dialS1(cfg.Transport, log, args.stop)
	if err != nil {
		if errors.Is(err, errStopped) {
			return nil // interrupted while waiting for S1; clean exit
		}
		return fmt.Errorf("dial s1: %w", err)
	}
	defer client.Close()

	servers, err := buildServers(cfg, client, args.caDir, log)
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		return errors.New("no capture surfaces enabled (see capture.* in promptfence.yaml)")
	}
	return serveAll(servers, args.stop, cfg.Gateway.ShutdownTimeout(), log)
}

// namedServer is one enabled surface's HTTP server plus a label for logs and
// the per-surface connection cap applied to its listener.
type namedServer struct {
	name     string
	srv      *http.Server
	maxConns int
}

// buildServers constructs an *http.Server for each enabled surface. It binds no
// sockets (that happens in serveAll), so it is safe to unit-test. It loads the
// CA only when the MITM surface is enabled.
func buildServers(cfg config.Config, client transport.Client, caDir string, log *logger.Logger) ([]*namedServer, error) {
	var servers []*namedServer
	// One limiter shared by every surface: the memory bound that matters is
	// process-wide (all surfaces buffer bodies on the same heap), not per-surface.
	limiter := inflight.New(cfg.Gateway.MaxInflight)
	// newSrv builds a surface server. readTimeout bounds the time to read a whole
	// request (headers + body) — a slow-loris guard. It is left zero for the MITM
	// surface: that surface hijacks the connection for long-lived CONNECT tunnels,
	// so a whole-connection read deadline would sever legitimate tunnels.
	newSrv := func(name, addr string, h http.Handler, readTimeout time.Duration) *namedServer {
		return &namedServer{
			name:     name,
			maxConns: cfg.Gateway.MaxConns,
			srv: &http.Server{
				Addr:              addr,
				Handler:           h,
				ReadHeaderTimeout: cfg.Gateway.ReadHeaderTimeout(),
				ReadTimeout:       readTimeout,
				IdleTimeout:       cfg.Gateway.IdleTimeout(),
			},
		}
	}

	// base_url: the reverse-proxy gateway.
	if cfg.Capture.BaseURL.IsEnabled() {
		g, err := gateway.New(cfg.Gateway, client, gateway.WithLogger(log), gateway.WithLimiter(limiter))
		if err != nil {
			return nil, fmt.Errorf("build base_url gateway: %w", err)
		}
		servers = append(servers, newSrv("base_url", cfg.Gateway.Listen, g, cfg.Gateway.ReadTimeout()))
	}

	// browser/mcp: the shared cert-free ingest endpoint. It binds once and
	// admits only the enabled cert-free surfaces via the AllowSource gate.
	if cfg.Capture.Browser.IsEnabled() || cfg.Capture.MCP.IsEnabled() {
		h := checksvc.New(client, checksvc.Options{
			MaxBodyBytes: cfg.Gateway.MaxBodyBytes,
			Logger:       log,
			// Strict attribution: with no DefaultSource, a header-less request
			// fails closed rather than being silently attributed to a surface.
			AllowSource: enabledSources(cfg.Capture),
			Limiter:     limiter,
		})
		servers = append(servers, newSrv("ingest", cfg.Capture.IngestListen, h, cfg.Gateway.ReadTimeout()))
	}

	// mitm: scoped HTTPS interception (the only surface needing a CA).
	if cfg.Capture.MITM.IsEnabled() {
		caStore := caDir
		if cfg.Capture.MITM.CADir != "" {
			caStore = cfg.Capture.MITM.CADir
		}
		c, err := ca.Load(caStore)
		if err != nil {
			return nil, fmt.Errorf("load CA for mitm surface: %w", err)
		}
		p, err := proxy.New(c, client, proxy.Options{
			MaxBodyBytes:                  cfg.Gateway.MaxBodyBytes,
			Logger:                        log,
			UpstreamDialTimeout:           cfg.Gateway.UpstreamDialTimeout(),
			UpstreamResponseHeaderTimeout: cfg.Gateway.UpstreamResponseHeaderTimeout(),
			UpstreamTLSHandshakeTimeout:   cfg.Gateway.UpstreamTLSHandshakeTimeout(),
			Limiter:                       limiter,
		})
		if err != nil {
			return nil, fmt.Errorf("build mitm proxy: %w", err)
		}
		// readTimeout=0: the MITM surface hijacks connections for long-lived
		// CONNECT tunnels, which a whole-request read deadline would sever.
		servers = append(servers, newSrv("mitm", cfg.Capture.MITM.Listen, p, 0))
	}

	return servers, nil
}

// enabledSources returns the AllowSource gate for the ingest endpoint. Each
// config surface maps to its Source tag.
func enabledSources(cc config.CaptureConfig) func(model.Source) bool {
	allowed := map[model.Source]bool{}
	if cc.Browser.IsEnabled() {
		allowed[model.SourceBrowser] = true
	}
	if cc.MCP.IsEnabled() {
		allowed[model.SourceMCP] = true
	}
	return func(s model.Source) bool { return allowed[s] }
}

// serveAll runs every server until a signal arrives on stop or the first server
// fails. On either it shuts the rest down gracefully within shutdownTimeout and
// returns the first non-nil serve error (nil on a clean signalled shutdown).
func serveAll(servers []*namedServer, stop <-chan os.Signal, shutdownTimeout time.Duration, log *logger.Logger) error {
	// Buffered so a goroutine never blocks writing its result during shutdown.
	errc := make(chan error, len(servers))
	for _, s := range servers {
		s := s
		go func() {
			ln, err := net.Listen("tcp", s.srv.Addr)
			if err != nil {
				errc <- fmt.Errorf("%s: listen: %w", s.name, err)
				return
			}
			// Cap concurrently accepted connections so a runaway local client
			// cannot exhaust file descriptors/goroutines. 0 == unlimited.
			if s.maxConns > 0 {
				ln = netutil.LimitListener(ln, s.maxConns)
			}
			log.Info("pfcapture: surface listening",
				zap.String("surface", s.name),
				zap.String("listen", s.srv.Addr),
				zap.Int("max_conns", s.maxConns))
			if err := s.srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				errc <- fmt.Errorf("%s: %w", s.name, err)
				return
			}
			errc <- nil
		}()
	}

	shutdownAll := func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		for _, s := range servers {
			_ = s.srv.Shutdown(ctx)
		}
	}

	var firstErr error
	consumed := 0 // results already read from errc before the drain loop
	select {
	case err := <-errc:
		// A server exited on its own (bind failure or crash): tear the rest down.
		firstErr = err
		consumed = 1
		shutdownAll()
	case <-stop:
		log.Info("pfcapture: shutting down")
		shutdownAll()
	}

	// Drain every remaining result so no goroutine leaks and no late error is
	// dropped — including a non-ErrServerClosed error surfacing during graceful
	// shutdown on the signal path (consumed == 0 there, so all results remain).
	for i := consumed; i < len(servers); i++ {
		if err := <-errc; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// dialS1 builds the transport client, retrying while S1 is not yet accepting so
// pfcapture and S1 can start in any order. Returns the last dial error if S1
// never comes up within s1ConnectBudget, or errStopped if a shutdown signal
// arrives on stop while waiting.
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
			log.Info("pfcapture: waiting for s1 to accept", zap.String("mode", tc.Mode))
		}
		select {
		case <-stop:
			return nil, errStopped
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// defaultCADir returns the OS-appropriate default CA storage directory, matching
// mitm/ca's default so a CA trusted once stays valid across restarts.
func defaultCADir() string {
	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		return filepath.Join(configDir, "promptfence", "ca")
	}
	return filepath.Join(".", "promptfence", "ca")
}
