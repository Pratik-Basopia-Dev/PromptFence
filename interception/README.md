# PromptFence S0 — Interception & Enforcement

S0 is the local data-plane edge: it captures AI-bound HTTP traffic on loopback,
asks S1 for a `Verdict`, and enforces **ALLOW / WARN / REDACT / BLOCK** on the
outbound request *before* it reaches the AI provider. S0 never classifies content —
it only enforces the decision S1 returns.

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
| [mitm/ca/](mitm/ca/) | Local root CA + on-demand per-host leaf minting for TLS interception. |
| [mitm/proxy/](mitm/proxy/) | `elazarl/goproxy` MITM handler bound to the verdict pipeline; decrypts known providers only, tunnels the rest. |
| [checksvc/](checksvc/) | Verdict-only HTTP endpoint (`POST /v1/promptfence/check`) for IDE pre-send checks. |
| [engine/](engine/) | **Throwaway** stub of S1 (fixed rule set) so S0 runs end-to-end. Real detection is a separate component. |
| [proto/](proto/) | S0↔S1 wire schema (protobuf): `InterceptRequest` + `Verdict`; generated code committed. |
| [transport/](transport/) | S0↔S1 transport layer: `shared_memory` (mmap arena + UDS) and `grpc` (UDS/TCP + TLS/mTLS). |
| [internal/logger/](internal/logger/) | The single, common logging module (Zap + Lumberjack). See its [README](internal/logger/README.md). |
| [cmd/s1/](cmd/s1/) | The S1 host process — serves `engine.Stub` over the configured transport. |
| [cmd/demo/](cmd/demo/) | Two-process demo: spawns `cmd/s1`, drives the four actions across the transport boundary. |
| [cmd/pfproxy/](cmd/pfproxy/) | HTTPS MITM proxy host + optional checksvc; capture via `HTTP(S)_PROXY`. |
| [cmd/pfshim/](cmd/pfshim/) | CLI shim: injects proxy + CA-trust env vars, then `exec`s the wrapped command. |
| [clients/vscode-ext/](../clients/vscode-ext/) | VS Code / Cursor extension (TypeScript): explicit pre-send checks against checksvc. |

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

## Capture paths — proxy, CLI shim, IDE

The gateway is a reverse proxy (clients must target its port). Three additional
capture paths put S0 in front of traffic that would otherwise bypass it, all
reusing the same verdict pipeline and the same fail-closed / leak-free / ALLOW ·
WARN · REDACT · BLOCK contract:

- **HTTPS MITM proxy** — `cmd/pfproxy` runs an `elazarl/goproxy` forward proxy
  that decrypts TLS **only for known providers** and tunnels everything else
  opaquely. Point a client with `HTTPS_PROXY=http://127.0.0.1:8080` after
  trusting the local CA (`go run ./cmd/pfproxy -print-ca`).
- **CLI shim** — `cmd/pfshim -- <command>` injects the proxy + CA-trust env
  vars and `exec`s the child, so any proxy-aware tool (curl, git, node, python)
  is captured with no extra process in the data path.
- **IDE client** — `checksvc` exposes a verdict-only `POST /v1/promptfence/check`
  endpoint; the [VS Code / Cursor extension](../clients/vscode-ext/) uses it for
  explicit *Check Selection* / *Check Clipboard* pre-send checks.

`pfproxy` reuses the same `promptfence.yaml` (no schema change). See
[docs/mitm.md](docs/mitm.md) for the CA trust model, usage, security notes, and
cross-platform details.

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
- [docs/mitm.md](docs/mitm.md) — capture paths: local CA trust model, MITM proxy, CLI shim, IDE client; usage + security.

**Reference:**

- [internal/logger/README.md](internal/logger/README.md) — the logging module.

Whole-system architecture (S0–S4) lives at the repo root:
[../docs/architecture.md](../docs/architecture.md).
