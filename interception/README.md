# PromptFence S0 — Interception & Enforcement

S0 is the local data-plane edge: it captures AI-bound HTTP traffic on loopback,
asks S1 for a `Verdict`, and enforces **ALLOW / WARN / REDACT / BLOCK** on the
outbound request *before* it reaches the AI provider. S0 never classifies content —
it only enforces the decision S1 returns.

Module: `github.com/promptfence/s0` · Go 1.25.

Invariants S0 upholds everywhere:

- **Egress-only** — upstream responses stream back to the client untouched.
- **Fail-closed** — any failure to obtain or apply a verdict refuses the request;
  nothing reaches the AI upstream on an error.
- **Loopback-only** gateway bind; local TCP transport must be loopback; remote
  transport requires TLS + authentication.
- **Leak-free** — logs and error bodies never contain prompt/attachment/token content.

## Package map

| Package | Responsibility |
|---------|----------------|
| [model/](model/) | Provider-agnostic types (`InterceptRequest`, `Verdict`, `Span`, …). No logic. |
| [normalize/](normalize/) | Parse an Anthropic/OpenAI body into zero-copy text spans + attachment refs. |
| [enforce/](enforce/) | Pure functions producing bytes: `RewriteBody` (REDACT), `BlockResponse` (BLOCK), `Notice` (WARN). |
| [wire/](wire/) | Length-prefixed binary framing + a hand-rolled, bounds-checked codec (no reflection, no gRPC). |
| [transport/](transport/) | The `Verdicter` seam and its `inprocess` / `local` / `remote` implementations. |
| [config/](config/) | Load + validate `promptfence.yaml`; enforce the loopback/TLS security invariants at startup. |
| [gateway/](gateway/) | The loopback reverse proxy: capture → normalize → Evaluate → enforce → forward. |
| [engine/](engine/) | **Throwaway** stub of S1 (fixed rule set) so S0 runs end-to-end. Real detection is a separate component. |
| [internal/logger/](internal/logger/) | The single, common logging module (Zap + Lumberjack). See its [README](internal/logger/README.md). |
| [cmd/promptfence/](cmd/promptfence/) | The gateway process (graceful shutdown). |
| [cmd/s1/](cmd/s1/) | Standalone stub-S1 host — exercises the `local`/`remote` transports over a real socket. |
| [cmd/demo/](cmd/demo/) | Self-contained end-to-end demo of the whole request path in one process. |

## Build, test, run

```sh
go build ./...          # compile everything
go vet ./...            # static checks
go test ./...           # unit + integration + race + fuzz + security tests
go test -race ./...     # the concurrency-sensitive packages under the race detector
```

### The demo — see the whole path in one process

```sh
go run ./cmd/demo
```

It stands up a fake upstream, wires the real gateway in front of it with the
`inprocess` transport and the stub engine, then sends four crafted requests that
each land on a different action (ALLOW / WARN / REDACT / BLOCK) and prints what the
upstream actually received — proving REDACT scrubs the wire and BLOCK never contacts
the upstream.

### The gateway binary

```sh
go run ./cmd/promptfence -config promptfence.yaml
```

Loads config, wires engine → transport → gateway, serves on the configured loopback
address, and shuts down gracefully on SIGINT/SIGTERM. Copy
[promptfence.example.yaml](promptfence.example.yaml) as a starting point.

### The standalone S1 host (for local/remote transport)

```sh
go run ./cmd/s1 -address unix:///tmp/promptfence-s1.sock
```

Hosts the stub engine behind the real S0↔S1 wire protocol so the `local` and
`remote` transport modes can be exercised end-to-end. Point a gateway configured
with `transport.mode: local` (matching `address`) at it.

## Logging flags (both binaries)

Logging is configured by flags — kept out of `promptfence.yaml` so the log
destination/rotation can be tuned per invocation:

| Flag | Default | Meaning |
|------|---------|---------|
| `-log-level` | `info` | `debug` \| `info` \| `warn` \| `error` |
| `-log-file` | `""` (stderr) | log file path; enables Lumberjack rotation |
| `-log-format` | `json` | `json` (SIEM) or `console` (dev) |
| `-log-max-size-mb` | `100` | rotate after this many MiB |
| `-log-max-backups` | `5` | rotated files to keep |
| `-log-max-age-days` | `30` | days to keep rotated files |
| `-log-compress` | `true` | gzip rotated files |

`cmd/s1` adds transport flags: `-address`, `-auth-token-env`, `-tls-cert`,
`-tls-key`, `-tls-client-ca`, `-max-frame-bytes`, `-max-conns`, `-idle-ms`.

## Documentation

**Design (the "why"):**

- [docs/interception-enforcement-design.md](docs/interception-enforcement-design.md) — the S0 parent design.
- [docs/pure-core-normalizer-enforcer-design.md](docs/pure-core-normalizer-enforcer-design.md) — the pure core: data model + normalizer + enforcer.
- [docs/gateway-transport.md](docs/gateway-transport.md) — the I/O shell: gateway, transport modes, config, fail-closed matrix.

**Reference (the "how", code-anchored):**

- [docs/wire-protocol.md](docs/wire-protocol.md) — the exact S0↔S1 wire format, byte for byte.
- [internal/logger/README.md](internal/logger/README.md) — the logging module.

Whole-system architecture (S0–S4) lives at the repo root:
[../docs/architecture.md](../docs/architecture.md).
