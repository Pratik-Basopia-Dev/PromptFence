# `internal/logger`

The single, common logging module for PromptFence S0. Every component
(gateway, transport, engine, CLIs, background goroutines) logs through this
package. There are **no** per-component loggers and no other logging framework
in the tree.

## Why Zap + Lumberjack

- **[Uber Zap](https://github.com/uber-go/zap)** — fast, allocation-lean,
  structured logging. It owns encoding (JSON/console) and is safe for concurrent
  use by many goroutines, so we never wrap log calls in a mutex.
- **[Lumberjack](https://github.com/natefinch/lumberjack)** — size-based log
  file rotation with backup retention, age limits, and gzip compression. It owns
  **all** rotation; we implement none of our own. Its `Write` is mutex-guarded,
  so it too is concurrency-safe.

We delegate the two easy-to-get-wrong jobs (concurrent structured encoding and
rotation) to these libraries and keep our surface area tiny on top.

## Initializing

Call `Init` once at process start (typically in `main`) and `Sync` on shutdown:

```go
import (
    "github.com/promptfence/s0/internal/logger"
    "go.uber.org/zap"
)

func main() {
    if _, err := logger.Init(logger.DefaultConfig()); err != nil {
        // Do NOT ignore this — a misconfigured logger is a startup failure.
        panic(err)
    }
    defer logger.Sync()

    logger.Info("service starting", zap.String("addr", addr))
}
```

`Init` validates the config, builds the Lumberjack writer (or stderr), encoder,
core, and logger, and publishes it as the process-wide logger. It returns an
error rather than silently producing a broken logger — **do not ignore it**.

Before `Init` is called (and in tests/libraries) the package logger is a no-op,
so `logger.Info(...)` never panics and never leaks output.

## How components log

Components accept a `*logger.Logger` (dependency-injected), or use the
package-level functions which target the process-wide logger:

```go
// Package-level (process-wide logger):
logger.Info("verdict", zap.String("request_id", id), zap.String("action", act))

// Injected instance (gateway, transport server, ...):
g.logger.Warn("gateway: verdict unavailable", zap.String("request_id", id))

// Contextual child logger with fixed fields:
log := logger.With(zap.String("component", "scanner"))
log.Info("scan started")
```

The API is intentionally small and stable:

| Function / method | Purpose |
|---|---|
| `Init(Config) (*Logger, error)` | Build + install the process-wide logger |
| `L() *Logger` | The current process-wide logger (never nil) |
| `Nop() *Logger` | A logger that discards everything (tests, libraries) |
| `With(...zap.Field) *Logger` | Child logger with fixed fields |
| `Debug/Info/Warn/Error/DPanic/Panic/Fatal(msg, ...zap.Field)` | Level methods + package funcs |
| `Sync() error` | Flush buffers (call on shutdown) |
| `(*Logger).Zap() *zap.Logger` | Escape hatch to the underlying Zap logger |

### Structured fields

Fields use `zap.Field` constructors (`zap.String`, `zap.Int`, `zap.Duration`,
`zap.Error`, ...). We expose `zap.Field` directly instead of re-wrapping every
type — this keeps the API idiomatic and avoids a large, brittle shim. A typical
JSON record:

```json
{"level":"info","ts":"2026-09-10T12:00:00.123Z","msg":"gateway: verdict","request_id":"…","target":"openai","action":"ALLOW"}
```

Keys: `level`, `ts` (ISO-8601, millisecond durations), `msg`, plus your fields.
Errors add `caller` and, at `error` level and above, a `stacktrace`.

## Rotation, retention, and levels

All rotation is handled by Lumberjack, driven by `Config`:

| Field | Meaning | Default |
|---|---|---|
| `Level` | Minimum level (`debug`…`fatal`) | `info` |
| `FilePath` | Log file; **empty = stderr** (no rotation) | `""` |
| `Development` | `true` = human console encoder; `false` = JSON | `false` |
| `MaxSizeMB` | Rotate when the file reaches this size | `100` |
| `MaxBackups` | Rotated files to keep (`0` = keep all) | `5` |
| `MaxAgeDays` | Days to keep rotated files (`0` = no age limit) | `30` |
| `Compress` | gzip rotated files | `true` |

`DefaultConfig()` returns the production defaults above. The log path is
**configurable, never hardcoded** — set `FilePath`, or use the `-log-file`,
`-log-level`, `-log-format`, `-log-max-size-mb`, `-log-max-backups`,
`-log-max-age-days`, and `-log-compress` flags on the `promptfence` and `s1`
binaries.

For production, ship JSON (`Development=false`) to a file so a collector/SIEM can
ingest it. For local development, `Development=true` with an empty `FilePath`
gives readable console output on stderr.

## What must NEVER be logged (DLP)

PromptFence is a data-loss-prevention gateway. **Do not** log any of the
following, at any level:

- User prompts or completions / request or response **bodies**
- Source code or file contents
- PII
- Secrets, API keys, access tokens, passwords
- `Authorization` headers, cookies, or other credential material

Log **identifiers and metadata** instead: request IDs, targets, actions, sizes,
counts, durations, and decisions. There is no request-body or prompt logging in
this package, and none should be added. If logging a potentially sensitive value
is ever required for debugging, it must be **explicitly opt-in** (behind a
dedicated debug flag), off by default, and clearly documented here.

## Concurrency

Safe for concurrent use from any number of goroutines. Zap's core and
Lumberjack's writer are each internally synchronized; the process-wide logger is
swapped via an `atomic.Pointer`. We add **no** global mutex around logging.

## Testing

`go test ./internal/logger/` covers init and defaults, per-level filtering, file
creation, `With` field isolation, the console encoder, concurrent logging from
many goroutines (line count + per-line JSON validity, race-clean under
`-race`), size-based rotation and `MaxBackups` retention, gzip compression,
invalid-config rejection, and benign stderr `Sync`.
