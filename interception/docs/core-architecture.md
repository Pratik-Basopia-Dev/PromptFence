# S0 Core Interception Architecture

**Status:** Implemented · Module `github.com/promptfence/s0` · Go 1.26
**Scope:** the shared spine every capture surface reuses — capture an AI-bound
request, obtain a `Verdict` from S1, and enforce **ALLOW / WARN / REDACT / BLOCK**
on the outbound request *before* it reaches the provider.

Per-surface documents build on this one:

- [browser-interception.md](browser-interception.md) — Web AI via a browser extension.
- [mcp-interception.md](mcp-interception.md) — MCP clients via an `mcp.json` stdio redirect.
- [local-models-interception.md](local-models-interception.md) — local model servers / config-URL apps via a reverse-proxy gateway.
- [native-chat-apps-interception.md](native-chat-apps-interception.md) — native chat apps via a scoped HTTPS MITM.

---

## 1. Responsibility & boundaries

S0 is the **only** part of PromptFence that touches live application traffic. It does
three things and nothing more:

1. **Capture** the outbound AI request (prompt, attachments, params) before it leaves the machine.
2. **Normalize** it into a provider-agnostic `model.InterceptRequest` and hand it to **S1** for a decision.
3. **Enforce** the returned `model.Verdict` on the wire.

**S0 never classifies content.** Whether something is a secret / PII / source is
S1's call. S0's fail-closed rule is therefore about *verdict availability*, not
classification: whenever the authoritative verdict it needs cannot be obtained
(S1 unreachable, malformed body, incomplete decision), S0 **refuses** the request
and **never acts silently**.

**Egress-only (Phase 1):** S0 inspects the request *leaving* the machine. Model
responses stream back untouched.

Invariants upheld on every surface:

| Invariant | Meaning |
|---|---|
| **Egress-only** | Upstream responses are copied back verbatim. |
| **Fail-closed** | Any failure to obtain or apply a verdict refuses the request; nothing reaches the provider on error. |
| **Loopback-only** | Every listener binds `127.0.0.0/8` / `::1` / `localhost`; enforced at config load. |
| **Leak-free** | Logs and error/refusal bodies carry only id, target, action, host, size, duration — never prompt/attachment/token bytes. |

---

## 2. The four capture surfaces

All four are configured under `capture.*` in `promptfence.yaml`, all default-on,
all loopback, and all converge on one verdict pipeline (§3). Three are
**certificate-free**; only the MITM surface terminates TLS.

| Surface | Config key | Source tag | Mechanism | Enforce | CA? |
|---|---|---|---|---|---|
| **Web AI** (browser) | `capture.browser` | `browser` | Browser extension → ingest endpoint | client-side | No |
| **MCP clients** | `capture.mcp` | `mcp` | `mcp.json` stdio redirect → ingest endpoint | client-side | No |
| **Local models / config-URL apps** | `capture.base_url` | `local_gateway` | Base-URL redirect → reverse-proxy `gateway` | server-side | No |
| **Native chat apps** | `capture.mitm` | `proxy` | Scoped HTTPS MITM (`surfaces/mitm/proxy`) + MDM-pushed CA | server-side | **Yes** |

**Certificate-free is a hard rule, not a preference:** use a cert-free surface
whenever the target exposes one (browser, MCP redirect, or a configurable base
URL). A cert-free surface has no TLS to terminate, no CA to trust, and typically
runs pre-send — the lowest-latency, lowest-memory path, and it sidesteps
certificate pinning entirely. MITM is the **scoped last resort** for native apps
with no other capture path.

The two cert-free client surfaces (browser, MCP) hit the **same loopback ingest
endpoint** — `checksvc`, default `127.0.0.1:8788` — and differ only in the
`X-PromptFence-Source` header value. `checksvc` is **verdict-only**: it returns
the action + redaction spans as JSON and never forwards anything upstream, so the
client applies the decision itself. The two in-path surfaces (gateway on `:8787`,
MITM on `:8080`) enforce server-side and forward to the provider themselves.

---

## 3. The shared verdict pipeline

Every surface, however it captures, funnels through the same three pure steps.
This is the seam the whole design turns on:

```
capture → normalize.Normalize(...) → transport.Client.Evaluate(...) → enforce.*
```

```mermaid
%%{init: {'theme':'base','themeVariables':{'darkMode':true,'primaryColor':'#2d2d2d','primaryBorderColor':'#ff6b6b','primaryTextColor':'#ff6b6b','lineColor':'#ff6b6b','textColor':'#ff6b6b','clusterBkg':'#252525','clusterBorder':'#ff6b6b','edgeLabelBackground':'#1e1e1e','nodeBorder':'#ff6b6b'}}}%%
flowchart LR
    subgraph CF["Cert-free surfaces (enforce client-side)"]
        BR["Browser extension"]
        MCP["MCP stdio proxy"]
    end
    subgraph IP["In-path surfaces (enforce server-side)"]
        GW["gateway (base_url)"]
        MI["surfaces/mitm/proxy (native apps)"]
    end

    BR -->|POST + X-PromptFence-Source: browser| CS["checksvc\n:8788 ingest\n(verdict-only)"]
    MCP -->|POST + X-PromptFence-Source: mcp| CS

    CS --> N["normalize.Normalize\n→ model.InterceptRequest"]
    GW --> N
    MI --> N
    N --> EV["transport.Client.Evaluate\n(ctx, ir) → model.Verdict"]
    EV <-->|shared_memory / grpc| S1["S1 (engine.Stub today)"]
    EV --> ENF["enforce: RewriteBody /\nBlockResponse / Notice"]
    ENF -->|verdict JSON| CS
    ENF -->|inline on the wire| GW
    ENF -->|inline on the wire| MI
```

### 3.1 Data model (`model` package, `model/model.go`)

```go
type InterceptRequest struct {
    ID          string
    Source      Source          // local_gateway | proxy | browser | mcp
    Target      Target          // anthropic | openai | unknown
    Endpoint    EndpointClass   // completion | chat | document
    Host, Path  string
    Body        []byte          // THE single buffer; spans/attachments index into it
    PromptSpans []Span          // {Offset, Len} byte range of each text run
    Attachments []AttachmentRef // inline_base64 | path | external_url | unknown
    Model       string
}

type Verdict struct {
    Action     Action       // allow | warn | redact | block
    Redactions []Redaction  // {Span, Replacement []byte} — empty Replacement ⇒ "[REDACTED]"
    Reason     string
    Findings   []FindingMeta // {Category, Rule} — metadata only, never raw content
}
```

`Source` values are fixed: `SourceLocalGateway "local_gateway"`, `SourceProxy
"proxy"`, `SourceBrowser "browser"`, `SourceMCP "mcp"`. `SourceFromString`
recognizes **only** these four and returns `("", false)` on anything else — the
ingest endpoint fails closed on an unattributable source.

### 3.2 Normalize (`normalize` package, `normalize/normalize.go`)

```go
func Normalize(id string, src model.Source, target model.Target,
    host, path string, body []byte) (model.InterceptRequest, error)
```

- **Target:** if `target == TargetUnknown`, `DetectTarget(host)` maps
  `api.anthropic.com` → Anthropic, `api.openai.com` → OpenAI, else unknown. An
  explicit target overrides detection (a local server can force the OpenAI parser).
- **Dispatch:** Anthropic/OpenAI bodies go to their parser; unknown targets stay
  opaque (no spans, no error). Parsing uses `buger/jsonparser`; returned slices
  alias `body`, so each `Span{Offset, Len}` is a byte range *into* `body`
  (`subsliceOffset`) — zero-copy, and the same offsets drive REDACT.
- **Endpoint class** (`classifyEndpoint`): path containing `/chat/` → `chat`,
  suffix `/completions` → `completion`, else `chat`.
- **Attachments** (inline base64, path, external URL, or an unrecognized
  attachment-shaped block → `AttachUnknown`) are recorded as refs so nothing is
  silently dropped. Reading attachment *bytes* is deferred to S1.
- Never panics on hostile input; malformed bodies return an error so the caller
  fails closed. A `FuzzNormalize` test asserts no panic and all spans within `body`.

### 3.3 Enforce (`enforce` package, `enforce/enforce.go`)

```go
func RewriteBody(w io.Writer, body []byte, redactions []model.Redaction) error
func BlockResponse(target model.Target, reason string) (status int, jsonBody []byte)
func Notice(v model.Verdict) string
```

- **ALLOW / WARN:** forward `Body` unchanged; WARN also surfaces `Notice`.
- **REDACT:** `RewriteBody` sorts spans, validates in-bounds + non-overlap, then
  walks the body once — copy `[cursor:span.Offset]`, emit the replacement,
  advance `cursor = span.End()`, copy the tail. Replacement bytes are
  JSON-string-escaped so the rewritten body stays a valid provider payload.
  Default marker `[REDACTED]`. Peak memory O(buffer), not O(body). **Empty
  redaction spans on a REDACT verdict fail closed** — never forward a
  half-redacted body.
- **BLOCK:** `BlockResponse` builds a provider-native error JSON (Anthropic /
  OpenAI / minimal-unknown shapes), status `403`; the upstream is never contacted.

---

## 4. Verdict transport (S0 ↔ S1)

S1 runs in a **separate process** (in Phase 1 the throwaway stub host
`example/dummy-content-inspection`). S0 reaches it through one seam —
`transport.Client.Evaluate(ctx, ir) (model.Verdict, error)` — which is exactly the
`gateway.Verdicter` interface. The concrete carrier is config-driven
(`transport.mode`):

- **`shared_memory`** (default, local-only) — proto `InterceptRequest`/`Verdict`
  cross a file-backed `mmap` arena; a UDS control channel carries only tiny fixed
  frames (`Hello→HelloAck`, then `sigRequest`/`sigOK`/`sigErr` per call).
  Connection *i* owns slot *i*; every slot length is bounds-checked against
  `slot_bytes` before access. Any oversized/malformed frame drops the connection.
- **`grpc`** — protobuf over gRPC; local via `unix://` or **remote** via `tcp://`
  with mandatory TLS + auth (`tls.enabled=true`, `insecure_skip_verify=false`,
  and `auth_token_env` or full mTLS). Off-box traffic exists only here.

Both modes fail closed: any dial/handshake failure, RPC error, timeout, or decode
error collapses to `transport.ErrEvaluate`, which every in-path surface maps to a
502 refusal and every client surface maps to a client-side BLOCK. The gateway
never imports `transport` — it depends only on the `Verdicter` seam, keeping the
dependency one-directional. Full protocol, config schema, and the fail-closed
matrix are inline below; see the `transport/` package for the implementation.

### 4.1 Overall request sequence

```mermaid
%%{init: {'theme':'base','themeVariables':{'darkMode':true,'primaryColor':'#2d2d2d','primaryBorderColor':'#ff6b6b','primaryTextColor':'#ff6b6b','lineColor':'#ff6b6b','textColor':'#ff6b6b','actorBkg':'#2d2d2d','actorBorder':'#ff6b6b','actorTextColor':'#ff6b6b','signalColor':'#ff6b6b','signalTextColor':'#ff6b6b','labelBoxBkgColor':'#2d2d2d','labelBoxBorderColor':'#ff6b6b','labelTextColor':'#ff6b6b','loopTextColor':'#ff6b6b','noteBkgColor':'#3a2d2d','noteTextColor':'#ffd0d0','noteBorderColor':'#ff6b6b','activationBkgColor':'#3a2d2d','activationBorderColor':'#ff6b6b'}}}%%
sequenceDiagram
    participant C as AI client (any surface)
    participant S0 as S0 capture surface
    participant NORM as normalize
    participant TR as transport.Client
    participant S1 as S1 (engine.Stub)
    participant ENF as enforce
    participant UP as AI provider

    C->>S0: outbound AI request (prompt + attachments)
    S0->>S0: read body, bounded by max_body_bytes
    S0->>NORM: Normalize(id, source, target, host, path, body)
    NORM-->>S0: InterceptRequest (spans + attachment refs) | error → fail closed
    S0->>TR: Evaluate(ctx, ir)
    TR->>S1: proto InterceptRequest (shared_memory / grpc)
    S1-->>TR: proto Verdict (action, redactions, reason)
    TR-->>S0: model.Verdict | ErrEvaluate → fail closed (502 / client BLOCK)
    alt ALLOW
        S0->>UP: forward body unchanged
    else WARN
        S0->>UP: forward body + sanitized X-PromptFence-Notice
    else REDACT
        S0->>ENF: RewriteBody(body, spans)
        ENF-->>S0: rewritten body (empty spans → fail closed)
        S0->>UP: forward rewritten body + notice
    else BLOCK
        S0-->>C: provider-native 403 (upstream NEVER contacted)
    end
    UP-->>C: response streamed back untouched (egress-only)
```

> For the two cert-free surfaces the "forward" arrows happen **inside the client**
> (browser extension / MCP proxy), because `checksvc` returns only the verdict.
> For the gateway and MITM surfaces S0 itself forwards.

---

## 5. The unified host — `cmd/pfcapture`

One binary starts only the surfaces enabled in `capture.*`, all sharing a single
S1 transport client:

- **Flags:** `-config` (default `promptfence.yaml`), `-ca-dir` (default
  `os.UserConfigDir()/promptfence/ca`), `-print-ca`, plus standard `-log-*`.
- **`-print-ca`** prints `<ca-dir>/ca-cert.pem` and exits — no CA is generated and
  no sockets are bound.
- **`run`** loads + validates config, initializes logging, then `dialS1` retries
  `transport.NewClient` every 200 ms up to a 30 s budget (an interrupt exits
  cleanly). `buildServers` then wires each enabled surface to that one client:
  - `capture.base_url` → `gateway.New(...)` on `gateway.listen` (default `:8787`).
  - `capture.browser || capture.mcp` → a single `checksvc.New(...)` on
    `capture.ingest_listen` (default `:8788`), gated by `AllowSource` built from
    the two toggles. No `DefaultSource` is set, so a header-less request fails closed.
  - `capture.mitm` → `ca.Load(...)` then `proxy.New(...)` on `capture.mitm.listen`
    (default `:8080`).
- Config load enforces the loopback invariant and rejects port collisions among
  enabled surfaces. **Zero enabled surfaces is an error.**

```
# Terminal 1 — the S1 host (throwaway stub engine; see example/)
go run ./example/dummy-content-inspection -config promptfence.yaml
# Terminal 2 — the capture host (starts only the enabled surfaces)
go run ./cmd/pfcapture -config promptfence.yaml
```

---

## 6. Fail-closed matrix (shared)

| Situation | Behavior |
|---|---|
| S1 unreachable / `Evaluate` errors | Refuse: 502 (in-path) or client-side BLOCK (cert-free) |
| Body exceeds `max_body_bytes` | Refuse 413; not forwarded |
| Known-target body unparseable | Refuse 400; not forwarded |
| REDACT with empty/invalid spans | Refuse 502; never forward a half-redacted body |
| Unknown / omitted ingest source | `checksvc` blocks (400 unknown source / 403 disabled source) |
| Unknown / zero-value verdict action | Refuse 502 |
| Panic anywhere in a handler | Recovered → 500 (or 502 in the proxy); nothing forwarded |
| CA trust missing (MITM only) | Handshake fails; CA is MDM-pushed in production; never a silent pass-through |

**Principle:** every failure resolves to a **visible** action; secrets never leak
because a component degraded.

---

## 7. Performance & resource budgets

S0 sits on live traffic on low-end devices, so limits are first-class:

- **Latency by `endpoint_class`:** `completion` — p50 < 5 ms, p95 < 10 ms, 50 ms
  hard ceiling, fast verdict only; `chat` — fast + inline full verdict (~0.1–0.6 s),
  measured at p99; `document` — held with progress UI / bounded timeout.
- **Memory:** single-buffer handling (spans/refs, never a concatenated
  `prompt_text`); REDACT is a streaming span rewrite; bodies above the cap spill
  to `mmap`/temp (deferred); explicit caps (`MAX_INFLIGHT`, `MAX_BODY_BYTES`, …)
  are the real governor, `GOMEMLIMIT` only a GC backstop.
- **CPU / connections (MITM):** decrypt only AI hosts (§ selective decryption in
  [native-chat-apps-interception.md](native-chat-apps-interception.md)); ECDSA
  certs + shared leaf key; pool/keep-alive upstream connections with session
  resumption + HTTP/2.

Concrete tuning parameters are benchmark-driven, not architectural.
