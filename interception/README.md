# PromptFence S0 — Interception & Enforcement

S0 is the local data-plane edge: it captures AI-bound traffic across **five
capture surfaces** (all on loopback), asks S1 for a `Verdict`, and enforces
**ALLOW / WARN / REDACT / BLOCK** on the outbound request *before* it reaches the
AI provider. S0 never classifies content — it only enforces the decision S1
returns.

Module: `github.com/promptfence/s0` · Go 1.26.

Invariants S0 upholds everywhere:

- **Egress-only** — upstream responses stream back to the client untouched.
- **Fail-closed** — any failure to obtain or apply a verdict refuses the request;
  nothing reaches the AI upstream on an error.
- **Loopback-only** gateway bind.
- **Leak-free** — logs and error bodies never contain prompt/attachment/token content.

S1 runs in a **separate process** (`cmd/s1`), communicating with S0 over a configurable
transport: **shared_memory** (default; mmap arena + UDS control) or **grpc** (UDS/TCP with
optional TLS/mTLS). See [Transports](#transports) and [docs/transport.md](docs/transport.md).

## Package map

| Package | Responsibility |
|---------|----------------|
| [model/](model/) | Provider-agnostic types (`InterceptRequest`, `Verdict`, `Span`, …). No logic. |
| [normalize/](normalize/) | Parse an Anthropic/OpenAI body into zero-copy text spans + attachment refs. |
| [enforce/](enforce/) | Pure functions producing bytes: `RewriteBody` (REDACT), `BlockResponse` (BLOCK), `Notice` (WARN). |
| [config/](config/) | Load + validate `promptfence.yaml`; enforce the loopback invariant at startup. |
| [gateway/](gateway/) | The loopback reverse proxy: capture → normalize → Evaluate → enforce → forward. |
| [mitm/ca/](mitm/ca/) | Local root CA + on-demand per-host leaf minting for the MITM surface. |
| [mitm/proxy/](mitm/proxy/) | `elazarl/goproxy` MITM handler bound to the verdict pipeline; decrypts known providers only, tunnels the rest. The **only** surface needing a CA. |
| [checksvc/](checksvc/) | The shared, cert-free **ingest endpoint** (`POST /v1/promptfence/check`) for the browser, hooks, and MCP surfaces; source-aware (`X-PromptFence-Source`) and gated per-surface. |
| [engine/](engine/) | **Throwaway** stub of S1 (fixed rule set) so S0 runs end-to-end. Real detection is a separate component. |
| [proto/](proto/) | S0↔S1 wire schema (protobuf): `InterceptRequest` + `Verdict`; generated code committed. |
| [transport/](transport/) | S0↔S1 transport layer: `shared_memory` (mmap arena + UDS) and `grpc` (UDS/TCP + TLS/mTLS). |
| [internal/logger/](internal/logger/) | The single, common logging module (Zap + Lumberjack). See its [README](internal/logger/README.md). |
| [cmd/s1/](cmd/s1/) | The S1 host process — serves `engine.Stub` over the configured transport. |
| [cmd/demo/](cmd/demo/) | Two-process demo: spawns `cmd/s1`, drives the four actions across the transport boundary. |
| [cmd/pfcapture/](cmd/pfcapture/) | **Unified capture host**: starts only the surfaces enabled in `capture.*` (base-URL gateway, shared cert-free ingest, scoped MITM), all loopback. |
| [cmd/pfproxy/](cmd/pfproxy/) | Standalone MITM-surface host + optional ingest endpoint; capture via `HTTP(S)_PROXY`. |
| [cmd/pfshim/](cmd/pfshim/) | CLI shim: injects proxy + CA-trust env vars, then `exec`s the wrapped command. |
| [clients/](../clients/) | Cert-free client artifacts: [browser-ext](../clients/browser-ext/), [hooks](../clients/hooks/), [mcp-proxy](../clients/mcp-proxy/), and the [vscode-ext](../clients/vscode-ext/) — all post to the ingest endpoint. |

## Build, test, run

```sh
go build ./...          # compile everything
go vet ./...            # static checks
go test ./...           # unit + fuzz + security tests
```

### The demo — two-process end-to-end

The demo spawns `cmd/s1` as a child process over the `shared_memory` transport and drives
the four actions (ALLOW / WARN / REDACT / BLOCK) across the real S0↔S1 boundary:

```sh
go run ./cmd/demo
```

It stands up a fake upstream, writes a temporary config, spawns the S1 host, builds the
gateway with the transport client, and prints what the upstream actually received — proving
REDACT scrubs the wire and BLOCK never contacts the upstream.

### Running S1 and the gateway separately

```sh
# Terminal 1 — the S1 host
go run ./cmd/s1 -config promptfence.yaml

# Terminal 2 — a gateway (or the demo)
go run ./cmd/demo
```

`cmd/s1` accepts standard logging flags (`-log-level`, `-log-file`, `-log-format`,
`-log-max-size-mb`, `-log-max-backups`, `-log-max-age-days`, `-log-compress`).

Copy [promptfence.example.yaml](promptfence.example.yaml) as a starting point for a
real gateway configuration.

## Capture surfaces

S0 captures AI-bound traffic through **five surfaces**, all configured under
`capture.*` in `promptfence.yaml`, all default-on, all loopback-bound, and all
sharing the same fail-closed / leak-free / ALLOW · WARN · REDACT · BLOCK
contract. `cmd/pfcapture` starts only the enabled ones. Four are
**certificate-free**; only the MITM surface terminates TLS.

| Surface | Config key | Mechanism | CA? |
|---|---|---|---|
| **Web AI** (browser) | `capture.browser.enabled` | [browser extension](../clients/browser-ext/) → ingest endpoint | No |
| **AI coding tools** | `capture.hooks.enabled` | [native hooks](../clients/hooks/) (`UserPromptSubmit`/`beforeSubmitPrompt`) → ingest endpoint | No |
| **MCP clients** | `capture.mcp.enabled` | [`mcp.json` redirect](../clients/mcp-proxy/) → ingest endpoint | No |
| **Local model servers / config-URL apps** | `capture.base_url.enabled` | base-URL redirect → reverse-proxy `gateway` (`gateway.listen`) | No |
| **Native no-hook chat apps** | `capture.mitm.enabled` | scoped HTTPS MITM (`mitm/proxy`) + MDM-pushed CA | **Yes** |

The three certificate-free surfaces share one loopback **ingest endpoint**
(`checksvc`, at `capture.ingest_listen`, default `127.0.0.1:8788`): each POSTs
the provider-shaped body with `X-PromptFence-Source: browser|hook|mcp`, receives
the verdict as JSON, and enforces it client-side. `checksvc` gates each surface
by its config toggle and fails closed on an unknown/omitted source.

- **base-URL** — point a local runtime (Ollama, LM Studio) or a config-URL app
  at the gateway port; the gateway is a reverse proxy that enforces inline.
- **MITM** — `cmd/pfproxy` (or `cmd/pfcapture`'s mitm surface) runs an
  `elazarl/goproxy` forward proxy that decrypts TLS **only for known providers**
  and tunnels everything else opaquely. Point a client with
  `HTTPS_PROXY=http://127.0.0.1:8080` after trusting the local CA
  (`go run ./cmd/pfproxy -print-ca`). `cmd/pfshim -- <command>` injects the
  proxy + CA-trust env vars for any proxy-aware CLI tool.

All hosts reuse the same `promptfence.yaml`. See
[docs/interception-enforcement-design.md](docs/interception-enforcement-design.md)
for the surface model and [docs/mitm.md](docs/mitm.md) for the CA trust model,
usage, security notes, and cross-platform details.

## Transports

S0↔S1 ships two carriers:

- **`shared_memory`** (default) — local-only. Big payload bytes live in a file-backed `mmap`
  arena; a Unix-domain-socket (UDS) control channel signals readiness. The protocol: PFSM
  magic + version, connection-owns-slot pool, `Hello→HelloAck` handshake with constant-time
  auth, one-byte control signals (`sigRequest`/`sigOK`/`sigErr`) per call. Fail-closed:
  oversized/malformed control frames or corrupted arena lengths drop the connection.

- **`grpc`** — protobuf over gRPC. Local via UDS, or **remote** ("over cloud") via TCP + TLS
  + mTLS/auth-token. Remote requires `tls.enabled=true`, `insecure_skip_verify=false`, and
  authentication (`auth_token_env` or mTLS `cert_file`/`key_file`). Fail-closed: any RPC
  error, timeout, or decode failure refuses the request (gateway 502).

Both modes serialize the same protobuf (`proto/s1.proto`); the difference is the carrier.
See [docs/transport.md](docs/transport.md) for the full protocol, config validation rules,
and the fail-closed matrix.

## Documentation

**Design (the "why"):**

- [docs/interception-enforcement-design.md](docs/interception-enforcement-design.md) — the S0 parent design.
- [docs/pure-core-normalizer-enforcer-design.md](docs/pure-core-normalizer-enforcer-design.md) — the pure core: data model + normalizer + enforcer.
- [docs/gateway.md](docs/gateway.md) — the I/O shell: gateway request lifecycle, config, fail-closed matrix.
- [docs/transport.md](docs/transport.md) — S0↔S1 transport: `shared_memory` + `grpc` protocol, config, fail-closed.
- [docs/mitm.md](docs/mitm.md) — the MITM surface: local CA trust model, MITM proxy, CLI shim; usage + security.

**Reference:**

- [internal/logger/README.md](internal/logger/README.md) — the logging module.

Whole-system architecture (S0–S4) lives at the repo root:
[../docs/architecture.md](../docs/architecture.md).
