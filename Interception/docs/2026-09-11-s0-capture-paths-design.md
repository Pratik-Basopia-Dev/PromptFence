# S0 Capture Paths — Design Spec

**Date:** 2026-09-11
**Status:** Approved for implementation (author-approved; requester offline with full delegation)
**Module:** `github.com/promptfence/s0` (Go 1.26.0) + a separate TypeScript client package.

> **Autonomy note.** This spec was produced under an explicit "make all reasonable
> engineering decisions yourself; do not stop for clarification" directive. Where a
> choice was ambiguous, the tie-breaker used was: *the simplest option that preserves
> the existing architecture, security, performance, and cross-platform requirements.*

## Goal

Add the three remaining S0 capture paths plus an IDE client, all feeding the **existing**
S0→S1 verdict pipeline (`normalize` → verdict engine over `transport` → `enforce`) with
identical ALLOW / WARN / REDACT / BLOCK semantics:

1. **Local Root CA + TLS MITM** — mint/persist a root CA and per-host leaf certs.
2. **HTTPS MITM Proxy** (`elazarl/goproxy`) — a forward proxy that decrypts TLS and runs
   the verdict pipeline on outbound provider requests.
3. **CLI Shim / Environment Injector** — wraps a child command, pointing its HTTP client and
   CA trust at the proxy.
4. **IDE Extension Client (TypeScript)** for VS Code/Cursor — a pre-send check that renders
   the verdict as UX, backed by a small loopback **check service**.

## Hard Constraints (Global)

- **Do NOT change the existing architecture.** No edits to `config`, `gateway`, `normalize`,
  `enforce`, `transport`, `engine`, `model`, `internal/logger`. New components import and
  reuse them; they never modify them. (Verified: every reuse below is satisfied by an existing
  exported symbol.)
- Go **1.26.0**. Cross-platform: **Windows 10 + Linux + macOS**. All new Go code compiles on
  all three (`GOOS=windows|darwin|linux go build`). Platform-specific code goes behind build tags.
- **Low latency, low memory.** No per-request goroutines beyond what the stdlib server/proxy
  already spawns; no gratuitous allocations or copies; reuse zero-copy span aliasing from
  `normalize`; leaf certs are cached.
- **Never log** prompts, secrets, tokens, source code, PII, private keys, or request/response
  bodies. Log only: request id, target, action, host, sizes, durations, error classes.
- New third-party dependency: `github.com/elazarl/goproxy v1.9.1` (explicitly requested). No
  other new Go deps. TypeScript deps limited to VS Code extension dev/test tooling.
- Test coverage target **90–100%** of meaningful lines per new package; race detector clean;
  `go vet` clean; builds on all three OSes.

## Architecture Overview

```
                                   ┌──────────────────────────────────────────┐
  Any TLS client ── CONNECT ─────▶ │  pfproxy (cmd/pfproxy)                     │
  (gh, curl, SDKs via shim)        │  ┌────────────┐   ┌──────────────────┐    │
                                   │  │ mitm/ca    │──▶│ mitm/proxy       │    │
  pfshim sets HTTPS_PROXY +        │  │ root CA +  │   │ goproxy MITM +   │    │
  CA-trust env, execs child ──────▶│  │ leaf certs │   │ verdict pipeline │    │
                                   │  └────────────┘   └────────┬─────────┘    │
  IDE ext ── POST /check ─────────▶│  ┌──────────────────────┐  │ transport.Client
                                   │  │ checksvc (HTTP JSON) │──┘ (== gateway.Verdicter)
                                   │  └──────────────────────┘  │                │
                                   └────────────────────────────┼────────────────┘
                                                                 ▼
                                                            S1 (cmd/s1)  ── engine.Stub
```

Both new request paths (proxy DoFunc and checksvc handler) perform the **same** four steps the
gateway already performs, using the **same** primitives:

1. read bounded body,
2. `normalize.Normalize(id, source, target, host, path, body)`,
3. `verdicter.Evaluate(ctx, ir)` (a `transport.Client`),
4. apply verdict with `enforce.BlockResponse` / `enforce.RewriteBody` / `enforce.Notice`.

The proxy then forwards to the **real** destination (goproxy's transport); checksvc never
forwards — it returns the verdict as JSON.

## Components

### 1. `interception/mitm/ca` — Root CA + leaf minting

Pure crypto library, no HTTP, no goproxy import. ECDSA P-256 keys (fast, tiny) for both root
and leaves.

```go
package ca

// CA holds a persisted root CA and an in-memory leaf-cert cache.
type CA struct { /* root tls.Certificate (Leaf parsed); cache map[string]*tls.Certificate + RWMutex */ }

// Load loads the root CA key+cert from dir, or generates and persists a new one
// (ca-cert.pem 0644, ca-key.pem 0600). dir is created 0700 if absent. Idempotent.
func Load(dir string) (*CA, error)

// LeafFor returns a leaf certificate valid for host (DNS SAN, or IP SAN if host is an IP),
// signed by the root. Cached by host; concurrency-safe.
func (c *CA) LeafFor(host string) (*tls.Certificate, error)

// TLSConfig returns a *tls.Config whose GetCertificate mints/serves leaves via LeafFor.
func (c *CA) TLSConfig() *tls.Config

// RootPEM returns the PEM-encoded root certificate (for trust distribution). No private key.
func (c *CA) RootPEM() []byte

// CertPath / KeyPath return the on-disk PEM paths under dir (for the shim / trust install).
func CertPath(dir string) string
func KeyPath(dir string) string
```

Design points: leaf notBefore backdated 5 min (clock skew), validity ~397 days (CA/B leaf max),
serials from `crypto/rand`, keyUsage/extKeyUsage for server auth, SANs only (no CN reliance),
`host` normalized (strip port, lowercase). Root: `IsCA`, pathlen 0, ~10-year validity, critical
basic constraints. Cache keyed by normalized host, guarded by `sync.RWMutex` (double-checked).
Persisted key file mode enforced to `0600`; on load, refuse a world-readable key? (warn-only —
do not fail, to stay cross-platform where Windows perms differ).

### 2. `interception/mitm/proxy` — MITM verdict handler

```go
package proxy

// Handler wires goproxy MITM to the S0 verdict pipeline. It reuses ca for leaf certs and
// v (a transport.Client) for verdicts. It does not own the transport or CA lifecycle.
type Handler struct { /* ca, v, logger, maxBody, upstream *http.Client-ish via goproxy */ }

type Options struct {
    MaxBodyBytes int64            // default 8 MiB; matches gateway default
    Logger       *logger.Logger  // default logger.Nop()
    // upstream dial/response-header/TLS timeouts (defaults mirror gateway.defaultUpstreamClient)
}

// New returns an *http.Handler (goproxy.ProxyHttpServer) configured for MITM + enforcement.
func New(c *ca.CA, v transport.Client, opts Options) (*goproxy.ProxyHttpServer, error)
```

Flow per intercepted request (`OnRequest().DoFunc`):
- Resolve `target := normalize.DetectTarget(req.URL.Hostname())`.
- **Only inspect** requests with a body and a known/inspectable target+endpoint; everything else
  passes through untouched (still MITM-decrypted, but no verdict) — keeps latency at ~0 for
  non-AI traffic and avoids parsing unknown payloads.
- Read body bounded by `MaxBodyBytes` (fail-closed 413 on over-limit).
- `normalize.Normalize(id, model.SourceProxy, target, host, path, body)`; error → fail-closed 400.
- `v.Evaluate(ctx, ir)`; error → fail-closed 502.
- Apply verdict:
  - **BLOCK** → return synthesized 403 response from `enforce.BlockResponse`, header
    `X-PromptFence-Blocked: 1`; **never forward**.
  - **REDACT** → `enforce.RewriteBody` into a fresh buffer; empty redactions → fail-closed 502;
    replace `req.Body`/`ContentLength`/`Content-Length`; stash `enforce.Notice` in `ctx.UserData`.
  - **WARN** → forward unchanged; stash notice.
  - **ALLOW** → forward unchanged.
  - default → fail-closed 502.
- `OnResponse` adds `X-PromptFence-Notice` (sanitized, ≤256) from `ctx.UserData` when present.

Fail-closed responses are provider-shaped where possible (reuse `enforce.BlockResponse` for BLOCK;
a small content-free JSON for 400/413/502, mirroring `gateway.refuse`). CONNECT to non-target
hosts is still MITM'd for simplicity, but DoFunc passes them through without inspection.

The proxy's own listen socket is loopback-only (validated at the command layer).

### 3. `cmd/pfproxy` — proxy + check host

Standalone process. Reuses the existing `promptfence.yaml` via `config.Load` **unchanged** (for
the `transport` block and `gateway.max_body_bytes`); proxy-specific knobs are flags:

```
pfproxy -config promptfence.yaml \
        -listen 127.0.0.1:8080 \          # MITM proxy listen (loopback enforced)
        -ca-dir ~/.promptfence/ca \        # CA storage dir
        -check-listen 127.0.0.1:8788 \     # optional; empty disables checksvc
        [-log-* flags identical to cmd/gateway]
```

`run()` mirrors `cmd/gateway`: load config, init logger, `dialS1` (reuse the same bounded-retry
pattern), `ca.Load`, build `proxy.New`, optionally build `checksvc.New`, serve both on their
listeners, graceful shutdown on SIGINT/SIGTERM. A `-print-ca` flag prints the root cert PEM path
and exits (used by the shim/install docs).

### 4. `interception/checksvc` — verdict-only HTTP service

```go
package checksvc

// New returns an http.Handler exposing POST /v1/promptfence/check. It normalizes the posted
// provider-shaped body, evaluates it via v, and returns the verdict as JSON. It never forwards.
func New(v transport.Client, opts Options) http.Handler

type Options struct {
    MaxBodyBytes int64
    Logger       *logger.Logger
}
```

Request: `POST /v1/promptfence/check` with header `X-PromptFence-Target: openai|anthropic`
(optional; else host/heuristic) and a provider-shaped JSON body (same schema the SDKs send).
Response JSON: `{ "action": "allow|warn|redact|block", "reason": "...", "notice": "...",
"redactions": [{"offset":N,"len":N}] }` — **no prompt text echoed back**, only spans + marker.
Errors fail-closed as `block` with 200? No — return HTTP 200 with `action` for allow/warn/redact,
HTTP 403 for block (so dumb clients still see a hard signal), and HTTP 5xx/4xx for
pipeline/parse errors with `action:"block"` in the body (fail-closed). Source recorded as
`model.SourceIDE`.

### 5. `cmd/pfshim` — environment injector

```
pfshim [-proxy 127.0.0.1:8080] [-ca-cert PATH] [-no-proxy LIST] -- <command> [args...]
```

Sets, for the child only (never mutating the parent env persistently):
- `HTTP_PROXY`/`HTTPS_PROXY` (+ lowercase) = `http://<proxy>`
- `NO_PROXY`/`no_proxy` passthrough/merge
- CA trust for common runtimes: `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`,
  `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` = `<ca-cert>`
Then executes the child:
- **Unix** (`exec_unix.go`): `syscall.Exec` (replaces process; cleanest signal/TTY behavior).
- **Windows** (`exec_windows.go`): `exec.Command` with inherited stdio, propagate exit code,
  relay Ctrl-C/interrupt.
Defaults: proxy `127.0.0.1:8080`, ca-cert = `ca.CertPath(defaultCADir())`. Flags/env override.
No network, no config file dependency.

### 6. `clients/vscode-ext` — VS Code / Cursor extension (TypeScript)

Separate package (own `package.json`, `tsconfig.json`), outside the Go module.

- **Command** `promptfence.checkSelection` (and `promptfence.checkClipboard`): sends the active
  selection / an input-box prompt to `checksvc` and renders the verdict.
- **UX:** ALLOW → subtle status-bar OK; WARN → warning notification with the notice; REDACT →
  info notification listing redaction spans + offer to copy a redacted version (redaction applied
  client-side using returned spans over the *local* text — server never returns content); BLOCK →
  modal error dialog, block.
- **Settings:** `promptfence.endpoint` (default `http://127.0.0.1:8788`), `promptfence.target`
  (auto/openai/anthropic), `promptfence.timeoutMs`.
- **Client module** (`src/client.ts`): thin `fetch` wrapper, fail-closed (network error/timeout →
  treat as BLOCK with a clear message). Pure, unit-tested with a mock fetch.
- **No secret/prompt logging.** Output channel logs action + reason only.

Because Copilot/Cursor's own "send" cannot be hooked without their APIs, the extension provides an
explicit pre-send *check* action (paste-gate workflow) rather than transparently intercepting the
IDE's AI calls — the transparent path is the proxy + shim. This is the honest, shippable scope.

## Data Flow (proxy path, happy + block)

1. `gh`/SDK opens TLS to `api.openai.com` through `pfshim`-injected `HTTPS_PROXY`.
2. goproxy MITMs using `ca.LeafFor("api.openai.com")`.
3. DoFunc reads body, `Normalize(..., SourceProxy, TargetOpenAI, ...)`, `Evaluate`.
4. ALLOW/WARN/REDACT → forward to real `api.openai.com`; response streamed back (egress-only),
   `X-PromptFence-Notice` added on WARN/REDACT.
5. BLOCK → 403 provider-shaped error returned to the client; upstream never contacted.

## Security Boundaries

- Proxy + checksvc listen **loopback only** (validated; reuse the loopback check style from
  `config.Validate`).
- Fail-closed everywhere (read/normalize/evaluate/enforce errors → refuse, never forward).
- Root CA private key persisted `0600`; never logged; `RootPEM()` exposes cert only.
- CA is a **local dev-trust** CA the user installs deliberately; docs warn it must never be shared
  and the key never leaves the machine.
- No body/prompt/secret in logs or in checksvc responses (spans only).
- Redaction reuses the audited `enforce.RewriteBody` (bounds-checked, non-overlapping).

## Testing Strategy (per package, 90–100%)

- **ca:** generate→persist→reload idempotency; leaf validity window/SAN/IP-SAN; leaf verifies
  against root (`x509.Verify`); cache hit returns same pointer; concurrent `LeafFor` race test;
  bad dir / unreadable / corrupt PEM error paths; key file mode.
- **proxy:** table of ALLOW/WARN/REDACT/BLOCK end-to-end through a real goproxy instance against a
  fake TLS upstream, driven by a client trusting the test CA; over-limit 413; normalize-error 400;
  evaluate-error 502 (fake failing Verdicter); non-target passthrough; notice header on WARN/REDACT;
  concurrency/race; body never leaked to logs (capture logger).
- **checksvc:** each action → correct JSON + status; bad JSON → fail-closed block; over-limit;
  wrong method/path 404/405; target header handling; no prompt echoed.
- **cmd/pfproxy:** `run` serves + enforces a BLOCK through the proxy against a real S1 (stub) +
  shuts down on SIGTERM; bad config; dial timeout; loopback enforcement; `-print-ca`.
- **cmd/pfshim:** env-map builder unit-tested (all vars set, overrides, NO_PROXY merge); child exec
  success/exit-code propagation (unix + a windows-buildable path); missing command error.
- **vscode-ext:** verdict→UX mapping and fail-closed client, with mocked `fetch` and mocked
  `vscode` API; redaction-span application correctness.

Also: `go build` for linux/darwin/windows; `go vet ./...`; `go test ./... -race`; coverage report.

## Key Decisions & Trade-offs

- **Reuse over refactor:** the proxy and checksvc re-run the read→normalize→evaluate→enforce steps
  using existing primitives rather than extracting a shared "apply verdict" helper out of
  `gateway` — extracting would modify audited gateway code. The duplicated glue is ~30 lines each
  and delegates all hard logic to `enforce`.
- **No config schema change:** `pfproxy` reads the existing `promptfence.yaml` (transport +
  max_body_bytes) and takes proxy knobs as flags. Zero risk to config's 95%-covered tests.
- **Own leaf minting** (vs. goproxy's built-in): a dedicated `ca` package is independently unit-
  testable, gives us the cache + persistence + trust-export the shim/IDE need, and is small.
- **IDE = explicit check, not transparent intercept:** transparent AI-call interception in the IDE
  needs vendor APIs we don't control; the transparent path is proxy+shim. The extension ships the
  honest pre-send check.

## Limitations (documented, intentional)

- Response-side DLP remains out of scope (egress/request-only, per existing architecture).
- Providers beyond OpenAI/Anthropic are passed through uninspected (parser coverage is a separate
  existing gap; the proxy inspects whatever `normalize` understands).
- Attachment bytes are still referenced, not shipped to S1 (existing deferral).
- The IDE extension is a pre-send check tool, not a transparent Copilot/Cursor interceptor.
- CA trust installation into OS/browser stores is documented, not automated (cross-platform trust
  installation is invasive and out of scope; the shim covers per-runtime env trust).
