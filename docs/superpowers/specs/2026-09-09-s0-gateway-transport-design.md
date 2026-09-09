# PromptFence — S0 Gateway & Transport (Component Design)

**Status:** Design
**Date:** 2026-09-09
**Parent:** [2026-09-04-s0-interception-enforcement-design.md](2026-09-04-s0-interception-enforcement-design.md)
**Scope:** make the S0 pure core (`model`, `normalize`, `enforce`, `attach`) *runnable* by adding
the I/O shell around it: a config-driven transport to S1, a local capture gateway, a stub S1
engine, and a `cmd/` entrypoint. Delivered in **three phases** so each is shippable, with the
real transports (shared-memory, gRPC) designed up front.

**Decisions locked (from brainstorming):**
- S0↔S1 transport is **config-file-driven** (`promptfence.yaml`, YAML), selectable between
  **local** (on-device S1) and **gRPC** (remote/cloud S1).
- **gRPC always means S1 is remote/cloud** → the gRPC client is tuned for WAN.
- **Local means S1 is on-device** → shared-memory / local IPC.
- **Everything platform-independent** (Linux/macOS/Windows): one config schema and one transport
  interface; only OS-specific bindings differ underneath.
- **S0 never classifies data.** The engine side returns a `Verdict` (the Action); S0 only
  enforces it. Fail-closed when the verdict cannot be obtained.
- First slice uses an **in-process stub engine** (throwaway fixed rules) purely to exercise
  enforcement end-to-end.

---

## 1. Two deployment modes

The transport choice defines where detection runs:

| Mode | S1 location | Transport | Use case |
|---|---|---|---|
| **local** | on-device | shared-memory + local IPC (UDS / named pipe) | low-footprint, offline, private (the default on-device story) |
| **grpc** | cloud / remote | gRPC over WAN (TLS/mTLS) | thin client, centralized detection |

S0 is identical in both modes — it calls one `Verdicter` interface and never knows which
transport is behind it.

---

## 2. Package layout

S0's pure core stays untouched (`model`, `normalize`, `enforce`, `attach`). New packages are
the I/O shell:

```
config/            loads promptfence.yaml → Config struct; validates at startup
transport/         Verdicter interface + implementations (local, grpc)
  transport.go       interface + factory (picks impl from Config)
  local.go           local transport (in-process P1 → separate-process IPC P2)
  grpc.go            gRPC client (P3); returns not-implemented until then
  ipc_unix.go        UDS binding (build tag) — P2
  ipc_windows.go     named-pipe binding (build tag) — P2
  shm_unix.go        POSIX shared memory (build tag) — P2
  shm_windows.go     file-mapping shared memory (build tag) — P2
engine/            stub S1: Evaluate(InterceptRequest) → Verdict (throwaway fixed rules)
gateway/           loopback HTTP reverse proxy: capture → normalize → Evaluate → enforce → forward
cmd/promptfence/   main: load config, build gateway, listen
proto/             protobuf messages + service (InterceptRequest, Verdict, Interception svc)
```

### 2.1 The seam

```go
// package transport
type Verdicter interface {
    Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}
```

- `New(cfg Config) (Verdicter, error)` picks the implementation from `transport.mode`.
- The interface is defined in Go `model` terms. Each transport marshals to/from the shared
  protobuf messages (§5) as needed. S0 code above the interface is transport-agnostic.

---

## 3. Request lifecycle (gateway)

```
client → gateway :listen
  → read request body (bounded by max_body_bytes)
  → normalize.Normalize(id, source, target=unknown→detect, host, path, body)
  → transport.Evaluate(ir) → Verdict          # engine/S1 decides the Action
  → enforce:
      ALLOW  → forward original body unchanged to upstream
      WARN   → forward original body; attach notice (header) 
      REDACT → RewriteBody(spans) → forward rewritten body
      BLOCK  → BlockResponse → return 403 to client; NEVER forward
  → stream upstream response back to client untouched   # egress-only (parent §1)
```

- **Egress-only:** responses are not inspected in this component.
- **Source** is `local_gateway` for this path; `target` is auto-detected from host/upstream
  (OpenAI-compatible first, since local model servers speak it).

---

## 4. Configuration (`promptfence.yaml`)

One schema across all platforms; only path *values* differ per OS. Located via `--config`
flag, else the per-OS default config dir. Validated on load (fail fast at startup).

```yaml
gateway:
  listen: "127.0.0.1:8787"              # loopback only
  upstream: "http://127.0.0.1:11434"    # real local model endpoint to forward to
  max_body_bytes: 8388608               # 8 MiB; larger → fail-closed

transport:
  mode: "local"                         # "local" | "grpc"
  local:
    endpoint: ""                        # P1: unused (in-process). P2: UDS path / pipe name
    shm_max_bytes: 16777216             # P2: bodies above inline threshold use shared memory
  grpc:                                 # P3 (defined now so shape is locked)
    endpoint: "dns:///s1.example.com:443"
    tls: true                           # mTLS for cloud
    auth_token_env: "PF_S1_TOKEN"       # token read from this env var, never stored in config
    timeout_ms: 5000
    keepalive_ms: 30000
    max_recv_bytes: 16777216
    retry: { max_attempts: 3, backoff_ms: 200 }
    compression: "gzip"
```

Validation rules: unknown `mode` → error; missing required fields for the selected mode →
error; `mode: grpc` before Phase 3 → explicit "not implemented in this build" startup error
(never silent).

---

## 5. Shared protobuf messages

One proto used by **both** transports so nothing is transport-specific and Phases 2/3 reuse
Phase 1's work. Mirrors the Go `model` types.

```proto
service Interception {
  rpc Evaluate(InterceptRequest) returns (Verdict);       // prompt path
  rpc EvaluateStream(InterceptRequest) returns (stream VerdictUpdate); // document path (P3)
}
// InterceptRequest, Verdict, Redaction, Span, AttachmentRef, FindingMeta
// map 1:1 to package model. Conversion helpers live in proto/ (model↔pb).
```

- **Body bytes handling differs by mode** (this is the honest constraint):
  - **local:** `InterceptRequest` carries a **shared-memory handle** to the body buffer
    (zero-copy). Small bodies may inline over the control channel.
  - **grpc:** shared-mem handles are **local-only and invalid over WAN**. Bytes stream over
    `EvaluateStream` or are size-gated per policy. The spec forbids sending a shm handle in
    grpc mode.

---

## 6. Phases

### Phase 1 — runnable local (in-process)
- `config`, `proto` (messages + model conversion), `transport.Verdicter` + `local` (in-process,
  calls `engine`), `engine` stub, `gateway`, `cmd/promptfence`.
- `grpc` mode → startup error. `local` mode → in-process engine.
- **Outcome:** `curl` an OpenAI-shaped request at the gateway and observe ALLOW/WARN/REDACT/BLOCK
  enforced for real against a fake/real upstream.

### Phase 2 — real local transport (on-device, separate process)
- Engine runs as its **own process**; gateway connects, health-checks, fail-closes if down.
- **Control channel:** length-prefixed protobuf over **UDS (Unix) / named pipe (Windows)**,
  behind a `localIPC` interface with build-tagged impls.
- **Data plane:** **shared-memory** region for body/attachment bytes (POSIX `shm_open`+`mmap`
  / Windows `CreateFileMapping`+`MapViewOfFile`); `InterceptRequest` carries the handle. Small
  bodies inline; bodies above threshold use shm.
- Same `Verdicter` interface — the gateway code does not change.

### Phase 3 — real gRPC (cloud)
- Wire the `Interception` gRPC service; reuse Phase-1 messages.
- **WAN-tuned client:** TLS/mTLS, per-RPC auth token (from env), deadlines, retry+backoff via
  gRPC service config, keepalive, max-recv size, gzip.
- **Stub gRPC S1 server** for tests (returns verdicts like the local stub).
- Enforce the "no shm handle over grpc" rule; stream bytes instead.

---

## 7. Error handling / fail-closed (parent §10)

| Situation | Gateway behavior |
|---|---|
| Body exceeds `max_body_bytes` | Refuse (413-style), do not forward |
| Known-target body unparseable | Refuse with reason, do not forward |
| `transport.Evaluate` errors (engine/S1 unreachable) | **Fail-closed:** refuse, do not forward |
| `mode: grpc` before Phase 3 | Startup error (explicit) |
| Verdict = BLOCK | `enforce.BlockResponse` → 403 to client; upstream never contacted |
| Verdict = REDACT with invalid spans | `RewriteBody` validates before writing; on error, fail-closed (do not forward a half-rewritten body) |

**Principle (inherited):** every failure resolves to a visible action; nothing leaks due to a
degraded component.

---

## 8. Testing

- **Unit:** `config` (valid/invalid YAML, defaults, unknown mode, missing fields); `proto`
  (model↔pb round-trip); `transport` (factory picks impl; grpc→not-implemented pre-P3; local
  dispatches to engine); `engine` stub (each rule → expected Action).
- **Integration (the real E2E):** gateway via `httptest` + a fake upstream. Assert:
  - ALLOW forwards byte-identical body;
  - REDACT forwards rewritten, still-valid provider JSON;
  - BLOCK returns 403 and the fake upstream is **never** hit;
  - oversized / unparseable / engine-down all fail-closed.
- **Phase 2:** IPC round-trip test per OS (build-tagged); shm handoff test.
- **Phase 3:** client↔stub-server test with TLS, timeout, and retry paths.
- Reuse existing normalize fuzz + coverage gate; no new fuzz targets needed.

---

## 9. Out of scope (YAGNI)

CA/MITM proxy engine, CLI/IDE source-capture hooks, browser capture, response-side DLP, real
detection logic (real S1), and multi-target parsers beyond OpenAI-compatible for the gateway.
All are separate later components.

---

## 10. Open items

1. **Default per-OS config path** — pick the convention (e.g. `os.UserConfigDir()`-based) and
   document it.
2. **Engine process lifecycle (P2)** — does the gateway spawn the engine or attach to a running
   one? Health-check + restart policy.
3. **Inline-vs-shm threshold (P2)** — the body size above which local transport uses shared
   memory; tune from benchmarks (parent §9).
4. **gRPC retry idempotency (P3)** — confirm `Evaluate` is safe to retry (it is read-only /
   no side effects) before enabling automatic retries.
5. **Attachment bytes over gRPC (P3)** — finalize streaming vs size-gating for large
   attachments in cloud mode.
