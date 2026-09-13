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
- **Span coordinate space (S1 contract):** a span covers the **raw, still
  JSON-escaped** string bytes. A newline inside a prompt is the two bytes
  backslash-n; a character written as a backslash-u escape occupies six bytes.
  **S1 must JSON-unescape a span before matching it** — a raw-byte matcher is
  evaded by escaping one letter of a sensitive word, which the provider unescapes
  back for the model. Redaction spans return in the same raw space;
  `enforce.RewriteBody` escapes only the replacement bytes it writes.
- **Inspected today:** Anthropic `system` (string and text-block array) and
  `messages[].content` (string and text blocks); OpenAI `messages[].content`
  (string and text parts). Not yet walked: Anthropic `tool_result` blocks and
  OpenAI `messages[].tool_calls[].function.arguments` / `tools[]` descriptions.
  Those are real exfil channels; extending the walk is tracked, not silently
  assumed covered.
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
  Default marker `[REDACTED]`. The rewrite is a single forward pass with no
  intermediate copies, but peak memory is still O(body): the surfaces buffer the
  whole request before evaluating, and REDACT writes the rewritten copy into a
  second buffer, so a redacted request is resident roughly twice over. This is
  what `max_inflight` bounds (see § Performance & resource limits). **Empty
  redaction spans on a REDACT verdict fail closed** — never forward a
  half-redacted body.
- **The verdict is untrusted input.** In `grpc` mode S1 may be off-box, so
  `RewriteBody` bounds what it will act on before it allocates: at most 65 536
  spans (matching `normalize`'s span ceiling, so a well-behaved S1 never hits it),
  at most 4 KiB per replacement (a replacement is a marker, not a payload — an
  unbounded one would inflate the forwarded body past the `max_body_bytes` we
  admitted), and each replacement must be valid UTF-8. Escaping can make bytes
  legal *inside* a JSON string; it cannot make invalid UTF-8 legal JSON, so an
  invalid replacement is refused rather than forwarded as a body the provider
  would reject.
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
  Local-trust hardening on the server side: the control socket and arena parent
  directories are created `0700`, the UDS itself is `chmod 0600` after bind (a
  default-umask socket is world-connectable, and connecting *is* the whole
  handshake), the arena is opened `O_NOFOLLOW` so a planted symlink cannot redirect
  the mapping, and the `slots × slot_bytes` geometry is overflow-checked and capped
  at 1 GiB at config load. Because a connection owns its slot for its whole
  lifetime, a hung evaluator would park that slot forever — so the server bounds
  each `Evaluate` with `call_timeout_ms`.
  On the client side `call_timeout_ms` bounds the **whole** call, the wait for a
  pooled connection included: every surface hands `Evaluate` a deadline-free
  `r.Context()`, so an unbounded wait would hold one of the process-wide
  `max_inflight` slots for as long as the client kept its socket open. A round trip
  that desyncs its connection drops it (control frames carry no request ids, so
  reusing it would risk cross-talk) and the pool re-dials **on demand**, when a
  request actually needs a connection — so an S1 restart costs capacity only until
  the next request, and never permanently. Re-dialing also re-checks the advertised
  arena path and re-maps the arena when S1 replaced the file: `serveSHM` unlinks the
  arena on shutdown, and a mapping outlives an unlink, so a recovered connection
  would otherwise round-trip against a dead inode. With no connection left and S1
  still down, `Evaluate` refuses immediately rather than waiting out the deadline.
- **`grpc`** — protobuf over gRPC; local via `unix://` or **remote** via `tcp://`
  with mandatory TLS + auth (`tls.enabled=true`, `insecure_skip_verify=false`,
  and `auth_token_env` or full mTLS). Off-box traffic exists only here. A `unix://`
  listener is `chmod 0600` after bind, and the server caps concurrent streams per
  connection so one peer cannot open unbounded work.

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
| More than `max_inflight` bodies buffered | Refuse 503 after a 2 s wait; `checksvc` answers with a `block` verdict |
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
  `prompt_text`); REDACT is a single-pass span rewrite; bodies above the cap spill
  to `mmap`/temp (deferred); explicit caps are the real governor, `GOMEMLIMIT`
  only a GC backstop. The caps that actually bound resident bytes today:
  - `gateway.max_body_bytes` (default 8 MiB) — the largest body any HTTP surface
    will buffer; over-limit is a 413 refusal.
  - `gateway.max_inflight` (default 16) — how many bodies may be buffered *at
    once*, shared by the gateway, `checksvc` and the MITM proxy (one limiter
    instance for the process). Worst-case resident request bytes are
    `max_inflight × max_body_bytes`, not `max_conns × max_body_bytes`. A request
    waits up to 2 s for a slot, then is refused **503** (cert-free surfaces get a
    `block` verdict body — refusal is still fail-closed). `0` disables the bound.
  - `gateway.max_conns` (default 1024) — accepted-connection ceiling per listener
    (`netutil.LimitListener`); it bounds fds and goroutines, not buffered bytes.
  - `transport.slots × transport.slot_bytes` — the shared-memory arena, validated
    at config load against a 1 GiB total.
  - `normalize` internal ceilings: 65 536 prompt spans, 1 024 attachments,
    64 levels of JSON nesting. `strictJSON` walks the token stream **once** — the
    two things a single stream walk misses (trailing content after the top-level
    value, and truncation, neither of which `encoding/json`'s stream decoder reports
    as an error) are handled inline instead of by a second full `json.Valid` scan.
  - `enforce.RewriteBody` verdict ceilings: 65 536 redaction spans, 4 KiB per
    replacement, replacements must be valid UTF-8 (see §3.3).
  - MCP wrapper (`surfaces/mcp-proxy`): `PROMPTFENCE_MAX_LINE_BYTES` (8 MiB per
    JSON-RPC line), `PROMPTFENCE_MAX_INFLIGHT` (default 8 concurrent checks; stdin
    is paused at that mark and requests are refused at 8× it).
- **CPU / connections (MITM):** decrypt only AI hosts (§ selective decryption in
  [native-chat-apps-interception.md](native-chat-apps-interception.md)); ECDSA
  certs + shared leaf key; pool/keep-alive upstream connections with session
  resumption + HTTP/2.

Concrete tuning parameters are benchmark-driven, not architectural.

---

## 8. Observability

S0 runs on someone else's laptop. There is no debugger, no profiler and usually no
reproduction, so the log is the only diagnostic instrument — which is why the
levels are split by *audience* rather than by severity alone.

**`info` — the audit record.** One line per inspected request, carrying
`request_id`, `source`, `target`, `action`, `reason`, `size` and `duration`. This
is the "never silent" commitment in the log: `reason` is included so a BLOCK says
*which* rule fired, and it is passed through the same sanitizer as the notice
header because S1 controls the string. Runs at fleet volume; nothing here is
per-stage.

Also at `info`, once per process: **`pfcapture: effective config`** — the
configuration actually in force, defaults included. It is not behind the debug
flag on purpose. Every triage begins with "what was this endpoint running?", and a
question you can only answer by restarting with a flag is one you cannot answer
about an incident that already happened. Values only; no secrets (the gRPC auth
token is read from an env var whose *name* is all that appears).

**`warn`/`error` — a refusal happened.** Every fail-closed path logs one, and each
carries the *cause*: the transport error behind "policy engine unavailable", the
dial error behind "upstream request failed", the ceiling behind "redaction
failed". The error values on these paths are sentinels or fixed literals with
counts and span offsets — never body-derived text (verified for `transport` and
`enforce`; `httpx` read failures are reported as an `error_type` only, because a
parse-layer error can quote its input).

**`debug` — S0 explaining itself.** Off by default; `-log-level debug`. Not a
per-stage trace: a debug record exists only where it answers a question no other
record answers, because a trace per stage buries the two or three lines that
actually locate a fault. A normal request adds **two** records at the surface plus
**one** from the transport.

| Record | Answers |
| --- | --- |
| `… normalized` (`prompt_spans`, `attachments`) | did the parser recognize the body at all? Zero spans on a non-empty body is the usual cause of "PromptFence ignored my data" |
| `shm: round trip` (`took`, `pool_wait`, `dirty`) — or `grpc: round trip` | S1's true service time (`took` excludes pool contention), and whether requests are queueing on the conn pool: non-zero `pool_wait` means `slots` (8) is low against `max_inflight` (16) |
| `gateway: upstream responded` (`status`, `upstream_path`, `took`) | was the *provider* slow, and did it relay a 4xx/5xx? `upstream_path` is here because base-URL joining is what turns a working provider into a 404 |
| `proxy: CONNECT tunneled uninspected` (`host`) | **why an app was not captured** — almost always a host that failed `DetectTarget` |
| `proxy: known host not inspected` | rarer variant of the above: a host we *did* decrypt, then skipped for a bodyless method or nil body |
| `… slow admission` (`admit_wait`, `max_inflight`) | is `max_inflight` the bottleneck, or S1? Logged only past `inflight.SlowWait` (25 ms) — an instant admission is the norm and says nothing |
| `… redacted` (`body_bytes_before/after`) | did the rewrite actually change anything? |
| `shm: acquire failed` (`tracked`, `slots`) | pool exhaustion, as distinct from a slow S1 — the two produce the same 502 |
| `shm: discarded dirty conn` / `redialed` / `arena re-mapped` | the S1-restart recovery path, which is otherwise invisible: the redial-failure warning is throttled to one line per 30 s |
| `grpc: round trip failed` (`code`) | which gRPC status is behind the 502 — `unavailable` (S1 down), `deadline exceeded` (S1 slow) and `unauthenticated` (bad token) are otherwise identical at the surface |

**The JavaScript surfaces have their own switch.** Two capture surfaces are not
Go processes and so are not covered by `-log-level`: the browser extension and the
MCP stdio wrapper. Both matter for triage because each sits *upstream* of `checksvc`
— when the request never arrives, the Go log is silent by construction, and
without these records both sides go dark at the same moment.

| Surface | Switch | Destination | Answers |
| --- | --- | --- | --- |
| `browser-ext` (`background.js`, `content.js`) | `chrome.storage.local.set({ pfDebug: true })` — read at startup and followed live, because an MV3 service worker cannot be restarted on demand mid-incident | the service worker console (`chrome://extensions` → "service worker"), at `console.info` | which of the five fail-closed causes fired. All five reach the user as the same block: connection refused, timeout (`timed_out`), a 403 refusing the surface, an unreadable/malformed verdict, and a redact verdict whose spans would not apply |
| `mcp-proxy` (`index.js`) | `PROMPTFENCE_DEBUG=1` in the `mcp.json` env | **stderr only** — stdout is the JSON-RPC channel, so a record written there is read by the client as a malformed message | method names, byte counts and verdict actions for gated calls |

The same DLP invariant applies verbatim: prompt text is never logged on either
surface. The extension logs the prompt's *length* as a number, and the redaction
failure path logs the span **count** rather than the spans, whose offsets index
prompt bytes and therefore locate the secret. Values these surfaces did not choose
— a verdict `reason`, an unknown `action`, an error message — are passed through a
`sanitizeForLog` mirroring `checksvc`'s `sanitizeLogValue`: control characters
stripped so a newline cannot forge a second record, length capped so a value
cannot flood the log. Canary tests on both surfaces drive every branch with a
recognizable secret in the prompt and fail if it appears in any record.

One record on each surface is deliberately *not* behind the flag, for the same
reason `pfcapture: effective config` is not: it answers a question you cannot
re-ask after the fact. `inpage.js` announces `network interceptor active on <host>`
so a user can tell whether the extension is wired into the page at all, and
`background.js` reports a `checkPrompt` that threw at `console.error`, since that
indicates a bug in the worker and the user cannot be asked to reproduce a bug with
a flag on.

Three rules hold this together, all enforced by tests:

- **Debug does not relax the DLP invariant.** Debug records carry counts, sizes,
  durations, ids and decisions. The one thing they add beyond `info` is
  destination hostnames for traffic S0 chose *not* to inspect — that is why the
  level is opt-in. `TestDebugRecordsNeverContainBodyContent` sends a canary
  string through the pipeline and fails if it appears anywhere in the log.
- **Debug must cost nothing when off.** These sites are per-request, so fields
  that need work (`time.Since`, length scans) are guarded by
  `logger.DebugEnabled()` — a cached bool, since the level is fixed at `Init`.
  Zap would drop the record, but only after the caller had already built the
  fields.
- **Debug must stay readable.** `TestDebugVolumePerRequestStaysSmall` caps the
  records one request may produce and names the ones deleted for redundancy
  (`request received`, `admitted`, `evaluated`, `forwarding upstream`), so a
  per-stage trace cannot creep back. Corollaries applied throughout: never time
  the same work at two layers (the transport owns S1 latency, so no surface times
  its own `Evaluate`), and log conditions conditionally.

`TestDebugLevelEmitsDiagnosticRecords` exists because `-log-level debug` was once a
no-op: the flag was wired correctly but the codebase contained **zero** `Debug`
call sites, so `debug` and `info` produced byte-identical output.

**Rotation** is Lumberjack's, and only when `-log-file` is set — the default is
stderr, where retention belongs to whatever supervises the process. Defaults:
rotate at 100 MB, keep 5 gzipped backups, 30 days. There is deliberately **no
zap sampling**: sampling drops audit records, which contradicts "never silent",
and disk is already bounded by rotation.
