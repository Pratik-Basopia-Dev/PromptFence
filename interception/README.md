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
- **Loopback-only** gateway bind.
- **Leak-free** — logs and error bodies never contain prompt/attachment/token content.

Today S1 runs **in-process**: the gateway calls the stub engine directly, with no
serialization and no separate process. An out-of-process S1 is future work and sits
behind the same `Verdicter` seam (see [docs/gateway.md](docs/gateway.md) §7).

## Package map

| Package | Responsibility |
|---------|----------------|
| [model/](model/) | Provider-agnostic types (`InterceptRequest`, `Verdict`, `Span`, …). No logic. |
| [normalize/](normalize/) | Parse an Anthropic/OpenAI body into zero-copy text spans + attachment refs. |
| [enforce/](enforce/) | Pure functions producing bytes: `RewriteBody` (REDACT), `BlockResponse` (BLOCK), `Notice` (WARN). |
| [config/](config/) | Load + validate `promptfence.yaml`; enforce the loopback invariant at startup. |
| [gateway/](gateway/) | The loopback reverse proxy: capture → normalize → Evaluate → enforce → forward. |
| [engine/](engine/) | **Throwaway** stub of S1 (fixed rule set) so S0 runs end-to-end. Real detection is a separate component. |
| [internal/logger/](internal/logger/) | The single, common logging module (Zap + Lumberjack). See its [README](internal/logger/README.md). |
| [cmd/demo/](cmd/demo/) | Self-contained end-to-end demo of the whole request path in one process. |

## Build, test, run

```sh
go build ./...          # compile everything
go vet ./...            # static checks
go test ./...           # unit + fuzz + security tests
```

### The demo — see the whole path in one process

```sh
go run ./cmd/demo
```

It stands up a fake upstream, wires the real gateway in front of it with the stub
engine, then sends four crafted requests that each land on a different action
(ALLOW / WARN / REDACT / BLOCK) and prints what the upstream actually received —
proving REDACT scrubs the wire and BLOCK never contacts the upstream.

Copy [promptfence.example.yaml](promptfence.example.yaml) as a starting point for a
real gateway configuration.

## Documentation

**Design (the "why"):**

- [docs/interception-enforcement-design.md](docs/interception-enforcement-design.md) — the S0 parent design.
- [docs/pure-core-normalizer-enforcer-design.md](docs/pure-core-normalizer-enforcer-design.md) — the pure core: data model + normalizer + enforcer.
- [docs/gateway.md](docs/gateway.md) — the I/O shell: gateway request lifecycle, config, fail-closed matrix.

**Reference:**

- [internal/logger/README.md](internal/logger/README.md) — the logging module.

Whole-system architecture (S0–S4) lives at the repo root:
[../docs/architecture.md](../docs/architecture.md).
