// Package logger is the project's single, common logging module. Every component
// logs through this package instead of rolling its own logging — today the
// gateway, and any component added later.
//
// It is built on Uber Zap (fast, allocation-lean, structured) writing through a
// Lumberjack rotating file. We deliberately delegate the two hard, easy-to-get-
// wrong jobs to those libraries: Zap owns concurrency-safe structured encoding,
// Lumberjack owns size/age/backup rotation and compression. We add no global
// mutex — Zap cores and the Lumberjack writer are each already safe for
// concurrent use by many goroutines.
//
// # Usage
//
//	if _, err := logger.Init(logger.DefaultConfig()); err != nil { ... }
//	defer logger.Sync()
//
//	logger.Info("scan completed", zap.String("request_id", id), zap.Int("n", n))
//
//	log := logger.With(zap.String("component", "scanner"))
//	log.Info("scan started")
//
// Fields use zap.Field constructors (zap.String, zap.Int, zap.Error, ...). We
// expose zap.Field directly rather than re-wrapping every type — that keeps this
// API small and stable while staying idiomatic.
//
// # Sensitive data (DLP)
//
// This is a data-loss-prevention project: NEVER log user prompts, source code,
// PII, secrets, API keys, tokens, auth headers, cookies, or request/response
// bodies. Log identifiers and metadata (request_id, sizes, durations, decisions)
// — not content. There is no request-body or prompt logging in this package, and
// none should be added except behind an explicit, documented, opt-in debug flag.
//
// The rule is not relaxed at debug level. Debug records exist to explain S0's own
// behaviour — what the parser found, how long S1 took, which slot served the
// round trip — and carry counts, sizes, durations, ids and decisions only. The one
// thing debug records add beyond info is destination hostnames for requests S0
// chose NOT to inspect (proxy passthrough), because "why was my app not
// captured?" is unanswerable without it; that is why the level is opt-in and off
// by default.
//
// # What earns a debug record
//
// A debug record must answer a question that no other record already answers. A
// per-stage trace does not qualify: an incident is diagnosed from a handful of
// distinguishing facts, and a record per stage buries them — at which point the
// level stops being used, which costs more than the missing lines ever would. So:
//
//   - Log the fact, not the step. "The parser found 0 spans" is a diagnosis;
//     "normalize finished" is not.
//   - Do not time the same work at two layers. The transport records S1 round-trip
//     latency, so no surface times its own Evaluate call.
//   - Prefer conditional records for conditions. A slow admission is worth a line;
//     the instant admission that happens every time is not.
//   - Rare and load-bearing beats frequent and uniform. The shm recovery records
//     fire almost never and explain an outage; a per-request "request received"
//     fires always and explains nothing.
package logger

import (
	"os"
	"sync/atomic"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// global holds the process-wide logger. atomic.Pointer makes Init (typically once
// at startup) and concurrent logging safe without a mutex. It starts as a no-op
// so calls before Init neither panic nor leak output.
var global atomic.Pointer[Logger]

func init() { global.Store(Nop()) }

// Logger is a thin, stable wrapper over *zap.Logger. The application depends on
// this type, not on Lumberjack and only lightly on Zap (its field constructors).
type Logger struct {
	z *zap.Logger
	// debug caches whether debug records are enabled, so request-path code can
	// skip building fields it would only throw away. The level is fixed at Init
	// (there is no runtime level switch), so caching it is safe and makes
	// DebugEnabled a field read rather than a core call. See DebugEnabled.
	debug bool
}

// Init builds the logger from cfg, installs it as the process-wide logger, and
// returns it. It validates first and returns an error rather than silently
// producing a misconfigured logger — callers must not ignore that error.
//
// Steps: validate config -> apply defaults -> build the Lumberjack writer (or
// stderr) -> build the Zap encoder -> build the Zap core -> build the logger ->
// publish it globally.
func Init(cfg Config) (*Logger, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.applyDefaults()

	var ws zapcore.WriteSyncer
	if cfg.FilePath != "" {
		// Lumberjack's Write is mutex-guarded, so AddSync (no extra Lock) is safe.
		ws = zapcore.AddSync(cfg.newRotatingWriter())
	} else {
		// Lock serializes concurrent writes to the shared stderr fd.
		ws = zapcore.Lock(os.Stderr)
	}

	core := zapcore.NewCore(cfg.encoder(), ws, cfg.level())
	// AddCallerSkip(1) accounts for this package's one-hop wrappers so "caller"
	// points at the application code, not at logger.go.
	z := zap.New(core,
		zap.AddCaller(),
		zap.AddCallerSkip(1),
		zap.AddStacktrace(zapcore.ErrorLevel),
	)

	l := &Logger{z: z, debug: core.Enabled(zapcore.DebugLevel)}
	global.Store(l)
	return l, nil
}

// Nop returns a logger that discards everything. Useful as a default for
// libraries and in tests.
func Nop() *Logger { return &Logger{z: zap.NewNop()} }

// L returns the current process-wide logger (never nil).
func L() *Logger { return global.Load() }

// Zap exposes the underlying *zap.Logger for the rare call that needs a Zap-only
// feature. Prefer the methods above.
func (l *Logger) Zap() *zap.Logger { return l.z }

// With returns a child logger that adds fields to every subsequent record. The
// child is independent; it does not change the global logger.
func (l *Logger) With(fields ...zap.Field) *Logger {
	return &Logger{z: l.z.With(fields...), debug: l.debug}
}

// DebugEnabled reports whether debug records are emitted. Guard a Debug call with
// it when the fields cost something to produce — a time.Since, a length scan, a
// string build. Zap already drops a disabled record, but it cannot skip the
// argument evaluation the caller does first, and these sites are on the
// per-request path of a service that must stay cheap on a low-end laptop.
//
//	if log.DebugEnabled() {
//	    log.Debug("stage done", zap.Duration("took", time.Since(t0)))
//	}
//
// A Debug call whose fields are already-computed values needs no guard.
func (l *Logger) DebugEnabled() bool { return l.debug }

// The level methods mirror Zap. Each is a single hop over the Zap method (see
// AddCallerSkip(1) above). DPanic panics only in development; Panic always
// panics after logging; Fatal calls os.Exit(1) after logging.
func (l *Logger) Debug(msg string, fields ...zap.Field)  { l.z.Debug(msg, fields...) }
func (l *Logger) Info(msg string, fields ...zap.Field)   { l.z.Info(msg, fields...) }
func (l *Logger) Warn(msg string, fields ...zap.Field)   { l.z.Warn(msg, fields...) }
func (l *Logger) Error(msg string, fields ...zap.Field)  { l.z.Error(msg, fields...) }
func (l *Logger) DPanic(msg string, fields ...zap.Field) { l.z.DPanic(msg, fields...) }
func (l *Logger) Panic(msg string, fields ...zap.Field)  { l.z.Panic(msg, fields...) }
func (l *Logger) Fatal(msg string, fields ...zap.Field)  { l.z.Fatal(msg, fields...) }

// Sync flushes buffered logs. Call it during graceful shutdown (defer Sync()).
// Syncing a console fd (stderr/stdout) commonly returns a harmless ioctl error
// on some platforms; those are swallowed so shutdown code can ignore the result.
func (l *Logger) Sync() error {
	if err := l.z.Sync(); err != nil && !isBenignSyncError(err) {
		return err
	}
	return nil
}

// Package-level convenience functions delegate to the current global logger, so
// most code can call logger.Info(...) directly. Each is one hop over the Zap
// method — matching the AddCallerSkip(1) set in Init.

// Debug logs at debug level via the global logger.
func Debug(msg string, fields ...zap.Field) { global.Load().z.Debug(msg, fields...) }

// DebugEnabled reports whether the global logger emits debug records.
func DebugEnabled() bool { return global.Load().debug }

// Info logs at info level via the global logger.
func Info(msg string, fields ...zap.Field) { global.Load().z.Info(msg, fields...) }

// Warn logs at warn level via the global logger.
func Warn(msg string, fields ...zap.Field) { global.Load().z.Warn(msg, fields...) }

// Error logs at error level via the global logger.
func Error(msg string, fields ...zap.Field) { global.Load().z.Error(msg, fields...) }

// DPanic logs at dpanic level via the global logger (panics in development).
func DPanic(msg string, fields ...zap.Field) { global.Load().z.DPanic(msg, fields...) }

// Panic logs at panic level via the global logger, then panics.
func Panic(msg string, fields ...zap.Field) { global.Load().z.Panic(msg, fields...) }

// Fatal logs at fatal level via the global logger, then calls os.Exit(1).
func Fatal(msg string, fields ...zap.Field) { global.Load().z.Fatal(msg, fields...) }

// With returns a child of the global logger with extra fields attached.
func With(fields ...zap.Field) *Logger { return global.Load().With(fields...) }

// Sync flushes the global logger's buffers.
func Sync() error { return global.Load().Sync() }
