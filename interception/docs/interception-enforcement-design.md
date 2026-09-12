# PromptFence — S0 Interception & Enforcement (Component Design)

**Status:** Design
**Date:** 2026-09-04
**Parent:** [architecture.md](../../docs/architecture.md) (§2 S0)
**Scope:** the first component — capture AI-bound traffic, hold it for a verdict, and apply
ALLOW / WARN / REDACT / BLOCK on the outbound request.

**Decisions locked for this component:**
- Capture through **five config-driven surfaces**, all default-on, all loopback,
  all sharing one verdict pipeline. Four are **certificate-free**; only the MITM
  surface needs a trusted CA:

  | Surface | Config key | Mechanism | CA? |
  |---|---|---|---|
  | Web AI (browser) | `capture.browser.enabled` | browser extension → ingest endpoint | No |
  | AI coding tools | `capture.hooks.enabled` | native hooks (`UserPromptSubmit`/`beforeSubmitPrompt`) → ingest endpoint | No |
  | MCP clients | `capture.mcp.enabled` | `mcp.json` stdio redirect → ingest endpoint | No |
  | Local model servers / config-URL apps | `capture.base_url.enabled` | base-URL redirect → reverse-proxy gateway | No |
  | Native no-hook chat apps | `capture.mitm.enabled` | scoped HTTPS MITM + MDM-pushed CA | **Yes** |

- The certificate-free surfaces (browser/hooks/mcp) POST plaintext to a single
  shared loopback **ingest endpoint** (`checksvc`) and enforce the returned
  verdict client-side; each self-identifies via `X-PromptFence-Source` and is
  gated per-surface.
- MITM is **scoped** — used only for native apps that expose no cooperative hook
  and no configurable base URL. It intercepts HTTPS via a **local root CA**,
  decrypting only known providers and tunneling all other TLS opaquely.
- The unified host `cmd/pfcapture` starts only the enabled surfaces.
- Phase-1 providers: **Anthropic (Claude), OpenAI (ChatGPT/API)**, and any
  OpenAI-compatible local runtime; web AI covered by the browser surface.

---

## 1. Responsibility & boundaries

S0 is the **only** part of PromptFence that touches live developer traffic. Its job:

1. **Capture** the outbound AI request (prompt, attachments, params) before it leaves the
   machine.
2. **Normalize** it into a provider-agnostic `InterceptRequest` and hand it to **S1 Core**
   for detection + a decision.
3. **Enforce** the returned verdict on the wire: forward as-is (ALLOW), forward with a
   visible note (WARN), forward a rewritten body (REDACT), or refuse with a developer-facing
   reason (BLOCK).

**Out of scope for S0:** detection logic (S3/S4), policy evaluation (S1), scoring. S0 is a
dumb-but-careful pipe with an enforcement gate. **S0 never classifies data itself** — whether
something is a secret/PII/etc. is S1's call. S0's fail-closed rule is therefore about *verdict
availability*, not classification: it must **fail-closed whenever the authoritative verdict it
requires cannot be obtained** (e.g. S1 unreachable → block), and **never act silently**.

**Egress-only for Phase 1:** S0 inspects the **request leaving** the machine. Model
**responses** stream through untouched (response-side DLP is a later phase).

---

## 2. Internal structure

```mermaid
flowchart TB
    subgraph CLIENTS["Cert-free client surfaces (JS/TS/shell)"]
        BROWSER["Browser extension"]
        HOOKS["AI coding-tool hooks"]
        MCPW["MCP stdio wrapper"]
    end

    subgraph S0["S0 — Interception & Enforcement (Go)"]
        direction TB
        INGEST["Ingest endpoint (checksvc)<br/>verdict-only, source-aware,<br/>per-surface gated"]
        GW["Reverse-proxy gateway<br/>(base-URL surface;<br/>plain HTTP, no CA)"]
        PROXY["Scoped MITM proxy<br/>(elazarl/goproxy;<br/>no-hook native apps)"]
        CAM["TLS & CA manager<br/>(root CA, leaf minting, trust install)"]
        NORM["Request normalizer<br/>→ InterceptRequest"]
        HOLD["Hold-for-verdict<br/>(sync prompt / async doc)"]
        ENF["Enforcer<br/>ALLOW / WARN / REDACT / BLOCK"]
        CLIENT["Core client<br/>(gRPC / shared-mem to S1)"]
    end

    S1["S1 — Main Core"]

    BROWSER -->|POST + X-PromptFence-Source| INGEST
    HOOKS -->|POST + X-PromptFence-Source| INGEST
    MCPW -->|POST + X-PromptFence-Source| INGEST
    INGEST --> NORM
    GW --> NORM
    PROXY --> NORM
    CAM --> PROXY
    NORM --> HOLD --> CLIENT
    CLIENT <-->|verdict / stream| S1
    HOLD --> ENF
    ENF -->|inline| GW
    ENF -->|inline| PROXY
    ENF -->|verdict JSON| INGEST
```

**Sub-components:**

| Sub-component | Lang | Role |
|---|---|---|
| Ingest endpoint (`checksvc`) | Go | Shared **cert-free** entry point for the browser/hooks/mcp surfaces: verdict-only `POST /v1/promptfence/check`, source-aware (`X-PromptFence-Source`), gated per-surface, fail-closed. Clients enforce the returned verdict. |
| Reverse-proxy gateway | Go | The **base-URL** surface: loopback reverse proxy in front of a local model port or config-URL app (plain HTTP, no TLS/CA) — normalize → verdict → enforce → forward inline (§4.1). |
| Scoped MITM proxy | Go | The **MITM** surface: terminates TLS via the local CA for no-hook native apps, decrypting known providers only and tunneling the rest. The only surface needing a CA. |
| TLS & CA manager | Go | Generates/stores the root CA, mints per-host leaf certs, installs trust (MDM in production). Used only by the MITM surface. |
| Request normalizer | Go | Provider-specific parsers → one `InterceptRequest` (extract prompt text + attachments). |
| Enforcer | Go | Applies the verdict; synthesizes block responses; rewrites bodies for redaction. Inline for gateway/MITM; returned as JSON spans for client-side surfaces. |
| Client artifacts | JS/TS/shell | Browser extension, coding-tool hooks, MCP wrapper (under `clients/`); capture the prompt, call the ingest endpoint, and apply the verdict client-side. |

---

## 3. TLS interception — local root CA + MITM (the MITM surface only)

MITM is the **scoped, last-resort** surface (§4): it exists only for **native
apps that expose no cooperative hook and no configurable base URL** (standalone
ChatGPT / Claude desktop and similar no-hook clients), where S0 must decrypt
their HTTPS to inspect it. The model: a **PromptFence root CA**, trusted locally
(pushed via MDM in production), used to mint **per-host leaf certificates** on
the fly, decrypting only known providers and tunneling all other TLS opaquely.
Every other surface is certificate-free and never touches this path — the
browser, hooks, and MCP surfaces read plaintext client-side, and the base-URL
surface proxies plain HTTP.

```mermaid
sequenceDiagram
    participant App as AI tool (client)
    participant Proxy as S0 Proxy
    participant CA as CA manager
    participant Up as Upstream (api.anthropic.com …)

    App->>Proxy: CONNECT api.anthropic.com:443
    Proxy->>CA: need leaf cert for api.anthropic.com
    CA-->>Proxy: leaf signed by PromptFence root (cached)
    App->>Proxy: TLS handshake (trusts root) ✓
    Proxy->>Up: separate TLS to real upstream (verifies real cert)
    App->>Proxy: encrypted request (decrypted here)
    Note over Proxy: inspect + enforce
    Proxy->>Up: forward / block / rewrite
```

### 3.1 CA lifecycle & key protection
- **Generated once per machine at install**, locally. The root private key **never leaves the
  device** and is never sent to the control plane.
- Stored in the OS secure store where available (macOS Keychain, Windows DPAPI/cert store,
  Linux: file with 0600 + optional libsecret). Least-privilege; only the agent service reads
  it.
- **Leaf certs** are minted per-host on demand and **cached** (in-memory + short-lived disk
  cache) to avoid re-minting each connection.
- **Reuse one shared leaf keypair across all hosts** (the google/martian pattern): generate a
  single ECDSA P-256 key at startup, so per-host minting is just **one `x509.CreateCertificate`
  CA signature** — no per-host key generation. With an ECDSA CA that signature is sub-millisecond,
  which is why **pre-warming is optional**: the first request to a host pays only that sub-ms
  signature and the cache absorbs the rest. Pre-mint only the fixed Phase-1 hostlist if you want
  to shave even that or avoid a startup thundering herd.
- **Bound the in-memory cert cache** (small LRU, SNI-keyed, sized to the target allowlist);
  re-verify expiry on cache hit and re-mint on expiry. Because §3.4 only decrypts allowlisted AI
  hosts, the working set is tiny and fixed — an unbounded cache would leak RSS on a long-lived
  agent for no benefit.
- **Certs use ECDSA (P-256), not RSA** — signing and handshakes are far cheaper on a weak
  CPU and keys are smaller, which matters directly for the low-end footprint target.
- Uninstall removes the root from all trust stores it was added to (tracked in a manifest).

### 3.2 Trust-store injection is per-target, not one-size-fits-all
This applies to the **MITM surface only** — the four cert-free surfaces never touch a trust
store. Different clients read trust from different places; in production the CA is pushed via
MDM, but for local/dev use the CA manager installs into each store below:

| Client family | Trusts CA via | Proxy routing via |
|---|---|---|
| **Browsers** (ChatGPT web) | OS store (Chrome/Edge) or **NSS store** (Firefox) | OS/system proxy or PAC |
| **VS Code / Cursor / Copilot** (Electron/Node) | OS store + **`NODE_EXTRA_CA_CERTS`** | VS Code `http.proxy` + OS proxy |
| **Claude Code CLI** (Node) | **`NODE_EXTRA_CA_CERTS`** | `HTTPS_PROXY` |
| **`gh` CLI** (Go) | OS store; else **`SSL_CERT_FILE`/`SSL_CERT_DIR`** | `HTTPS_PROXY` |
| **Anthropic/OpenAI SDKs** (various) | OS store or lang-specific bundle (`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`) | `HTTPS_PROXY` |

### 3.3 Certificate pinning — the known hard case
Some clients **pin** their upstream certificate and will reject our MITM leaf. This is the
single biggest risk to coverage.
- **Detect and surface, don't fail silently:** if a target pins and our leaf is rejected, S0
  reports "cannot inspect <host> (certificate pinning)" and applies the **configured
  pinned-host policy** (default for Phase 1: **fail-closed → block** the connection, so
  unmonitored egress can't slip through; configurable to allow-with-warning per policy).
- Maintain a **known-pinning host list** per target (validated during the target-integration
  spike) so behavior is predictable, not discovered at runtime.
- This is why the MITM surface is a **scoped last resort**, not the default: where a client can
  be captured cert-free (browser extension, native hook, or MCP redirect — all pre-send), we
  prefer that surface and never rely on MITM'ing a pinned client.

### 3.4 Selective interception — only decrypt AI traffic
The proxy sits on all routed traffic, but it must **not** decrypt everything. On the initial
`CONNECT` / TLS `ClientHello`, S0 reads the **SNI hostname** and decides:
- **Known AI host** (matches the §4 target allowlist) → **MITM and inspect**.
- **Anything else** (general browsing, telemetry, updates) → **splice through as a raw TCP
  tunnel, no decryption**, near-zero cost.

This is a major footprint/latency win on low-end devices: the double TLS crypto (decrypt +
re-encrypt) is paid **only for AI hosts**, and unrelated traffic sees no added latency. The
allowlist is data-driven from the target matrix so new targets don't require code changes.

### 3.5 Connection reuse (latency)
MITM does **two TLS handshakes** per intercepted connection (client↔proxy and proxy↔upstream).
To avoid paying that on every request, **pool and keep-alive upstream connections** per host so
the handshake cost is amortized across many requests instead of repeated cold.
- **Enable TLS session resumption** (session tickets / TLS 1.3 PSK) and **HTTP/2 multiplexing**
  on the proxy↔upstream side so re-connections skip the full handshake and many requests share
  one connection — further latency cut beyond raw pooling. Two Go gotchas that silently cost you
  this if missed:
  - **Upstream resumption is off unless you set it.** Go's client-side `tls.Config` does no
    resumption when `ClientSessionCache` is nil (the default) — set a shared
    `tls.NewLRUClientSessionCache(n)` on the upstream transport. (Server/client-facing tickets
    are on by default.) On the WAN upstream leg this saves a full RTT on TLS 1.2; on TLS 1.3 and
    the localhost leg the win is CPU (skipped cert + signature) — exactly what a weak CPU wants.
  - **A custom `TLSClientConfig` silently disables HTTP/2.** A MITM proxy always sets one, so Go
    downgrades the upstream to HTTP/1.1 unless you set `ForceAttemptHTTP2=true`. Also keep the
    client-facing leaf's ALPN (`NextProtos`) consistent with the upstream-negotiated protocol —
    you can't serve the client h2 while speaking http/1.1 upstream without translation.
- **Bound the pool — modestly** (max-idle-per-host + idle timeout). Go's `MaxIdleConnsPerHost`
  **defaults to 2**, which throttles reuse; but on an endpoint agent a high cap is wrong — 10 AI
  hosts × 64 idle conns = 640 idle sockets on a low-end machine. **Start at ~4–16 per host** and
  raise only from measured concurrency; HTTP/2 multiplexing means one connection already carries
  many requests, so you need far fewer. Each idle conn pins a socket, FD, and ~16–32 KB of TLS
  state, so set `IdleConnTimeout` (~60–90 s) to reap them and keep idle footprint near the §9
  target.

---

## 4. Target interception matrix (Phase 1)

**Certificate-free capture over MITM is a hard rule, not a preference:** **use a
cert-free surface whenever the target exposes one (browser, cooperative hook,
MCP redirect, or a configurable base URL); use MITM only when none is
available.** A cert-free surface has no TLS to terminate, no CA to trust, no
socket held, and typically runs pre-send — the lowest-latency, lowest-memory
path, and it sidesteps cert pinning entirely. (E.g. Claude Code exposes a
`UserPromptSubmit` hook; Cursor exposes `beforeSubmitPrompt`; web apps are
covered by the browser extension; MCP clients by an `mcp.json` stdio redirect.)
MITM is the **scoped last resort** for native apps with no hook and no
configurable base URL.

| Target | Surface | Config key | CA? | Why |
|---|---|---|---|---|
| **Web AI** (ChatGPT, Claude.ai, Gemini, Copilot, Perplexity, any site) | Browser extension → ingest | `capture.browser` | No | Reads the prompt in-page pre-send; covers arbitrary web AI |
| **Claude Code / Cursor / Copilot** | Native hooks → ingest | `capture.hooks` | No | Pre-submit hook is earliest + lowest overhead |
| **MCP clients** (Claude Desktop, Cursor, …) | `mcp.json` stdio redirect → ingest | `capture.mcp` | No | Wrapper inspects tool-call/prompt content in the stdio stream |
| **Local models** (Ollama, LM Studio, llama.cpp, vLLM, LocalAI, Jan …) + config-URL apps | Base-URL redirect → reverse-proxy gateway | `capture.base_url` | No | Plain HTTP on loopback; no MITM/CA; lowest overhead (§4.1) |
| **Native no-hook chat apps** (standalone ChatGPT / Claude desktop, …) | Scoped HTTPS MITM | `capture.mitm` | **Yes** | Only path when no hook and no base URL exist |

**Footprint implication:** because four of the five surfaces are certificate-free
and most targets are captured through them, the set of hosts that actually need
MITM (§3.4 allowlist) shrinks to the **no-hook native apps** — so the double-TLS
crypto cost is paid for very few connections on low-end devices.

**Target integration = a small spike per target** producing: exact hostnames, whether it
pins, which trust/proxy knobs work, and request body shape (for the normalizer). Tracked in
open items.

### 4.1 Base-URL surface — local models & config-URL apps
When the model runs **on the same device** (Ollama `:11434`, LM Studio `:1234`, llama.cpp
`:8080`, vLLM/LocalAI/Jan, etc.) — or an app lets you set a custom base URL — the request
goes to a **loopback endpoint over plain HTTP**. This is the **base-URL surface**
(`capture.base_url`): a small **reverse-proxy gateway** that sits in front of the model's
port (or the app's configured base URL), inspects the request, and forwards to the real
endpoint.

- **No MITM, no CA, no TLS decrypt** — it's plaintext loopback, so this is the **lowest-overhead
  and lowest-latency** capture path of all (no handshake, no crypto). Good fit for low-end.
- **Routing:** either bind the gateway on the model's port and move the real server to an
  internal port, or point clients at the gateway via the tool's base-URL/env (e.g.
  `OLLAMA_HOST`, `OPENAI_BASE_URL`).
- **Same pipeline:** normalize → verdict → enforce, identical to the other paths. Most local
  servers speak the **OpenAI-compatible** schema, so the existing OpenAI parser largely
  applies; add a small Ollama-native parser as needed.
- **Why still enforce for local models:** policy and audit stay uniform (secrets/PII shouldn't
  land in local model logs or prompt caches), and some "local" front-ends can still relay to
  cloud. Enforcement is consistent regardless of where the model runs.

---

## 5. Request normalization

Each provider has a different request shape; the normalizer parses the known ones into a
single structure so S1/S3/S4 never see provider specifics.

```
InterceptRequest {
  id              // correlation id
  source          // proxy | ide | cli | local_gateway
  target          // anthropic | openai | cursor | copilot | github | chatgpt_web | local | unknown
  endpoint_class  // completion | chat | document  → picks the latency tier (see §6)
  host, path
  body_ref        // THE single handle to the original body bytes — spans + attachments index
                  //   into it, and it is also what REDACT rewrites / ALLOW replays. One buffer,
                  //   no concatenated copy, no second "raw" handle.
  prompt_spans[]  // {offset, len} into body_ref for each user/system/message text run
  attachment_refs[] // {name, mime, offset+len in body_ref | shared-mem handle}  → S2 extraction
  params          // model, temperature, etc. (passed through)
}
```

- **Known targets** get precise parsers (Anthropic messages, OpenAI chat/completions, etc.).
- **Unknown host that looks like an LLM API** → policy decides (default: treat as
  inspectable; large/opaque bodies can be size-gated).
- **Attachments** ≥ threshold are passed to S1 by **shared-memory handle** (not copied), per
  the parent doc's transport config.
- **Spans/refs, not a concatenated `prompt_text`.** The normalizer records `{offset, len}`
  spans into `body_ref` for each text run rather than building one big concatenated string. S1
  receives references it can read in place. This removes an entire body-sized copy (raw +
  `prompt_text` + S1 copy + rewritten collapses toward just the raw body), and the same span
  offsets drive REDACT rewriting (§7). This is the single biggest memory win and should be done
  before implementation.
- **Zero/min-copy fast path.** For the common small-request case (native hook → normalize → S1
  → ALLOW), S0 must use **borrowed/slice-based representations** and **avoid converting request
  bytes to Go strings** unless a parser genuinely requires it — no `memcpy` chains, no JSON
  reconstruction on the happy path. Borrow a buffer, hand S1 slices, release on completion. This
  matters more than micro-optimizing certificate signing.
- **Classify the endpoint** (`completion` / `chat` / `document`) so the lifecycle can apply
  the right latency tier (§6). High-frequency completion endpoints must not run the full chat
  pipeline.
- **Inline base64 caveat (memory):** Anthropic/OpenAI embed images/files as **base64 inside
  the JSON body**, so the shared-memory optimization only helps *after* the body is already
  in RAM. Parsing such a body can transiently hold: the raw JSON (~1.33× the file), the
  decoded bytes, and — on REDACT — a re-encoded copy. Decode base64 attachments **directly
  into the shared-memory region** and avoid keeping the encoded + decoded forms both resident.
  - **Stream-parse, don't slurp:** use a byte-level streaming parser (**buger/jsonparser**, which
    allocates nothing and returns slices into the source; its `ReaderParser` reads in 64 KiB
    chunks) to locate the base64 field without a full decoded copy, then wrap the field's byte
    stream in a **`base64.NewDecoder`** feeding a fixed-size buffer that writes decoded bytes
    chunk-by-chunk to a temp file / mmap region as they arrive — not the whole ~1.33× raw body
    first. Avoid `fastjson`/`simdjson-go` on this path — both materialize memory proportional to
    the whole input, and simdjson needs AVX2 (a non-starter on low-end/ARM). Fall back to stdlib
    `encoding/json` `Decoder.Token()` where cgo/SIMD isn't available.
  - **Adaptive spill threshold — benchmark, don't lock.** The point of spilling is to bound
    *anonymous heap* growth, not to make RSS free (mmap'd pages still count toward RSS when
    resident — see §9). Small bodies are faster kept in RAM because the temp-file + mmap syscalls,
    FD use, and page faults dominate their latency. Start with tiers and tune from real numbers:
    - **0 – ~256 KB:** pooled in-memory buffer.
    - **~256 KB – ~2 MB:** benchmark RAM vs. spill per platform; pick the crossover empirically.
    - **> ~2 MB:** disk-backed bounded spool (`os.CreateTemp` + `mmap`); `MADV_SEQUENTIAL` before
      the scan pass, `MADV_DONTNEED`/unmap after. Spill to real disk, not tmpfs (tmpfs is RAM).
- **Avoid copy multiplication on REDACT:** never materialize a separate concatenated string;
  rewrite via the span offsets directly against `body_ref` (§7), streaming the result so peak
  memory is O(buffer), not O(body).

---

## 6. Request lifecycle — hold-for-verdict

S0 holds the outbound request until it has a verdict. This must honor the two-phase timing
from the parent design.

**Two hold modes (per capture surface, §4):**
- **Client-side capture (browser / hooks / MCP — cert-free, primary for most targets):** the
  extension, native hook, or MCP redirect POSTs the pre-submit content to the ingest endpoint,
  awaits the verdict, then lets the client send (or blocks/redacts it). No socket is held open
  on S0 and no TLS decrypt happens — lowest overhead.
- **In-path proxy (base-URL gateway / scoped MITM):** the request is already on the wire, so S0
  holds the socket while awaiting the verdict, subject to the timing rules below.

```mermaid
flowchart TB
    CAP["capture request"] --> NORM["normalize"]
    NORM --> SEND["send to S1 Core"]
    SEND --> DET["await fast verdict (~5ms)"]
    DET --> G1{"secret / blocking PCI?"}
    G1 -- "yes" --> BLOCK["BLOCK now (fail-closed)"]
    G1 -- "no" --> SIZE{"prompt or document?"}
    SIZE -- "prompt (KB)" --> NERIN["await full verdict inline (~0.1–0.6s)"]
    SIZE -- "document (MB)" --> ASYNC["async: hold + progress via client;\nproxy path → 'scanning' hold or deferred send"]
    NERIN --> VERDICT["final verdict"]
    ASYNC --> VERDICT
    VERDICT --> ENF["enforce: ALLOW / WARN / REDACT / BLOCK"]
```

**Timing rules (tiered by `endpoint_class`):**
- **The fast verdict is always awaited** (~5 ms) → instant block for secrets/PCI. This is the
  *only* thing S0 waits on for the completion tier below. (How the verdict is computed is S1's
  concern; S0 only awaits it.)
- **`completion` (e.g. Copilot autocomplete):** fires on near-every keystroke and needs
  sub-100 ms round trips. **Await only the fast verdict** (~5 ms); do **not** block on the full
  verdict. Let the full verdict resolve out-of-band (async/sampled) so it can't add 100–600 ms
  to every keystroke or multiply S1 load 10–100×.
  - **Enforcement-authoritative rule (no gap):** for the completion tier, **the fast verdict is
    the enforcement decision.** Two verdict classes:
    - **Fast verdict** → `BLOCK` (stop the request) or `PASS` (may leave). This is the only
      verdict that gates a completion request.
    - **Full verdict** → arrives later; it is **audit / policy-feedback only** and may inform
      *future* requests. It **cannot retroactively block** a request that has already left the
      machine — that's physically impossible, so the design must not pretend otherwise.
    - Implication: this tier trades completeness for latency by product decision. If a class of
      finding *must* be authoritative for a target, that target's endpoints must not be
      classified `completion` (raise them to `chat`).
- **`chat` (prompt-sized):** the full verdict is sub-second → **await inline**, then enforce.
  Added latency is acceptable. Note: for streaming chat, blocking before the first byte (§7)
  means **time-to-first-token grows by the full verdict latency (~5 ms + up to ~0.6 s)** —
  measure p99, not just p50.
- **Document-sized input (large attachment):** the full verdict takes seconds–minutes →
  **cannot block the socket that long**. Handling:
  - **Client-side path (browser / hooks / MCP):** show "Scanning large document… X%" and hold
    the send in the client UI until the async job resolves (best UX — a reason the cert-free
    client-side surfaces exist alongside the proxy surfaces).
  - **Proxy-only path (base-URL / MITM, no client UI):** hold with a bounded timeout; on exceed, **fail-closed**
    (reject with a "large attachment still scanning, retry" message) rather than forward
    unscanned. Configurable per policy.

---

## 7. Enforcement mechanics

| Verdict | On the wire | Developer sees |
|---|---|---|
| **ALLOW** | forward original body unchanged | nothing (optional audit log) |
| **WARN** | forward original body | non-blocking notice (client-side notice via extension/hook/MCP, or proxy-injected header where visible) |
| **REDACT** | forward a **rewritten body** with flagged spans replaced (e.g. `██`/token), re-serialized to the provider's exact schema | notice listing what was redacted |
| **BLOCK** | do **not** forward; return a **synthesized error** to the client | clear reason: which category/rule blocked it |

- **BLOCK response shape** is per-target so the tool surfaces it cleanly (e.g. an HTTP
  4xx + provider-style JSON error body the client renders as an error message). For streaming
  endpoints, block **before any bytes are forwarded**.
- **REDACT is a streaming rewrite, not a re-parse.** Given the flagged spans from S1, copy
  `body_ref` through to the upstream writer verbatim, substituting the replacement bytes only at
  each span boundary — `[0..100][SECRET][150..500]` → `[0..100][██████][150..500]`. No
  `prompt_text` reconstruction and no full-JSON re-serialization; peak memory is O(buffer), not
  O(body). The result stays a valid provider payload because only the flagged byte ranges change.
- **All actions are logged** as metadata-only events to S1 (never raw matched content) for the
  dashboard/audit.

---

## 8. Interface to S1 Core

> **Implemented:** the S0↔S1 interface ships as a `gateway.Verdicter` seam
> (`Evaluate(ctx, InterceptRequest) → Verdict`). The transport layer
> (`transport.NewClient`) satisfies it, handling cross-process communication via
> `shared_memory` (default) or `grpc` (local/remote). The protobuf schema
> (`proto/s1.proto`) is implemented and carries `InterceptRequest` + `Verdict`
> across the process boundary — see [transport.md](transport.md).

Transport per parent §9 (configurable shared-mem / gRPC over UDS / named pipe). Sketch:

```proto
service Interception {
  // prompt path: single verdict
  rpc Evaluate(InterceptRequest) returns (Verdict);
  // document path: stream progress + final verdict
  rpc EvaluateStream(InterceptRequest) returns (stream VerdictUpdate);
}

message Verdict {
  Action action;          // ALLOW | WARN | REDACT | BLOCK
  repeated Redaction redactions;   // spans to replace (REDACT)
  string reason;          // developer-facing
  repeated FindingMeta findings;   // categories/rules (no raw content)
}
message VerdictUpdate { oneof u { Progress progress; Verdict final; } }
```

- **S0 knows nothing about detection** — it sends text/attachments, receives a `Verdict`.
- Large attachment bytes cross by **shared-memory handle** referenced in `InterceptRequest`.

---

## 9. Performance & resource budgets

S0 sits on live traffic **on low-end devices** (limited RAM, weak CPU, slow disk, battery),
so it needs explicit limits — otherwise a burst of large requests spikes memory or a chatty
client spikes latency. These are first-class, not afterthoughts.

**Footprint budgets (low-end target):**

| Metric | Target |
|---|---|
| Idle RSS (no AI traffic) | small, event-driven; no polling |
| Idle CPU | ≈ 0 |
| Non-AI (spliced) connection overhead | ≈ 0 — not decrypted (§3.4) |
| Active RSS per in-flight request | bounded by the memory caps below |

**Latency budgets (per `endpoint_class`):**

| Class | Target round trip | Checks awaited |
|---|---|---|
| `completion` | **p50 < 5 ms, p95 < 10 ms, p99 < 20 ms; 50 ms hard ceiling** | fast verdict only (full verdict out-of-band) |
| `chat` | fast + inline full verdict (~0.1–0.6 s) | measured at **p99** |
| `document` | held with progress UI / bounded timeout | see §6 |

50 ms is the **ceiling, not the goal**. For client-side capture (native hook) the S0-added overhead
should budget roughly: capture < 1–2 ms, normalize < 1 ms, IPC < 1–2 ms, fast verdict < 3–5 ms
→ **S0 total p50 < 5 ms, p95 < 10 ms**. Sub-10 ms p95 on native hooks is the real product goal.

**Memory budgets & backpressure:**
- **Max in-memory body size** — bodies above the cap **spill to mmap/temp file**, not RAM.
- **Global memory budget** for in-flight requests; when exceeded, apply **backpressure**
  (queue or reject-with-retry) rather than accepting unbounded work.
- **Cap on concurrent in-flight held requests** and, separately, **concurrent held document
  scans** — each held scan pins both a buffer and a file descriptor, so bound both.
- **Single-copy handling:** spans/refs instead of a concatenated `prompt_text`; decode base64
  attachments straight into shared memory/mmap; REDACT is a streaming span rewrite over
  `body_ref` (§5, §7) so the body isn't resident three times over.

**CPU / connection efficiency:** only AI hosts are decrypted (§3.4); use ECDSA certs + a shared
leaf key (§3.1, pre-mint optional), and pool/keep-alive upstream connections (§3.5, with session
resumption + HTTP/2) so handshake and crypto cost is minimized and not paid per request.

**Go runtime footprint (low-end target):** the proxy is Go, so the runtime — not just our
buffers — drives idle RSS. Make these explicit or the "small idle RSS" target won't hold:

- **The real memory governor is explicit caps, not `GOMEMLIMIT`.** Deterministic bounds —
  `MAX_INFLIGHT_REQUESTS`, `MAX_BODY_BYTES`, `MAX_ATTACHMENT_BYTES`, `MAX_DOCUMENT_SCANS`,
  `MAX_CONNECTIONS`, `MAX_BUFFER_BYTES` — are what actually keep footprint predictable (the
  backpressure caps above). Set them from the S0 memory budget: device memory → S0 budget →
  these caps.
- **`GOMEMLIMIT` is a GC backstop, benchmark-tuned — not a fixed 90% rule.** Derive it from the
  S0 memory budget and validate per supported OS; a soft ceiling on `Sys − HeapReleased`, it
  keeps the default "double the live heap" GC target from OOM-ing under a burst, and with it in
  place you can hold `GOGC=100` or raise it to cut GC CPU. It's soft — it backstops the explicit
  caps, it doesn't replace them, and it can't rescue an already-full heap.
- **Return freed memory to the OS — evaluate per platform.** Go's memory-return behavior and
  `GODEBUG` settings (e.g. `madvdontneed` on Linux, where lazy `MADV_FREE` makes RSS *look* high
  even when reclaimable) are runtime-tuning details across Linux/Windows/macOS — treat them as
  footprint-benchmark candidates, not locked design. Call `debug.FreeOSMemory()` only after an
  unusually large body, off the hot path. Track **RSS, not VSS** (the runtime never unmaps VM).
- **Pool request/scan buffers** (`sync.Pool`) so bursty large-body traffic reuses buffers
  instead of churning the allocator and spiking RSS + GC.
- **Proxy library streams by default — buffer only the verdict input.** `elazarl/goproxy`
  (the chosen engine, §13) streams request/response bodies and does a raw `io.Copy` splice for
  non-MITM CONNECTs; it does **not** slurp whole bodies into RAM. The only buffering is what our
  `OnRequest` handler reads to compute a verdict — intrinsic to hold-for-verdict, and bounded by
  a `MaxBytesReader` size cap + the §9 spill threshold so a huge body can't blow up RSS.

---

## 10. Failure modes & fail-closed

| Situation | Behavior |
|---|---|
| S1 Core unreachable | **Fail-closed on missing verdict:** the required authoritative verdict is unavailable → **block** AI egress until Core is back (configurable grace for non-secret categories). S0 does **not** run any embedded classifier — it blocks because it can't get a verdict, not because it detected anything. |
| Certificate pinning blocks MITM | Surface + apply pinned-host policy (default block); prefer a cert-free surface (browser / hooks / MCP) for that client where one exists. |
| Large-doc scan exceeds timeout (proxy path) | Fail-closed: reject with retry message; never forward unscanned. |
| Malformed / unknown provider body | Treat as inspectable; if unparseable and policy requires, block with reason. |
| Unknown / omitted ingest source tag | Fail-closed: the ingest endpoint blocks a request whose `X-PromptFence-Source` is missing or unrecognized, or whose surface is disabled in config. |
| CA trust not installed (MITM surface) | Detect on handshake failure; the CA is MDM-pushed in production; don't silently pass through. |

**Principle:** every failure resolves to a **visible** action; secrets never leak due to a
degraded component.

---

## 11. Security considerations

- **Root CA key** is the crown jewel — a leak lets an attacker MITM the user. Store in OS
  secure store, 0600, agent-only; never transmit; support rotation + full uninstall cleanup.
- **S0 processes hostile input** (request bodies) — Go's memory safety helps; still fuzz the
  provider parsers and cap body sizes.
- **Least privilege:** the proxy binds localhost only; no remote admin surface.
- **Auditability:** trust-store changes are recorded in a manifest so install/uninstall is
  fully reversible and reviewable by the CISO buyer.

---

## 12. Open items

1. **Per-target integration spikes** (one each): exact hostnames, pinning behavior, working
   trust/proxy knobs, request body schema for the normalizer. Targets: Claude Code CLI,
   Anthropic API, Cursor, Copilot, OpenAI, ChatGPT web, `gh` CLI.
2. **System-proxy vs. transparent-proxy** on each OS (macOS/Windows/Linux) — decide default
   routing mechanism and how the agent sets it.
3. **Large-document proxy UX** — finalize the hold/timeout/deferred-send behavior on the
   proxy surfaces (base-URL / MITM) where there's no client UI to show progress.
4. **BLOCK response templates** per target so each tool renders the reason cleanly.
5. **CA rotation & enterprise pre-provisioning** — allow orgs to push a managed CA via MDM
   instead of per-machine generation.
6. **Redaction re-encoding fidelity** — confirm exact re-serialization per provider schema so
   rewritten bodies are always valid.
7. **Endpoint classification rules** — how each target's paths map to `completion` / `chat` /
   `document`, and the out-of-band full-verdict path for the completion tier (§6, §9).
8. **Resource-budget tuning (benchmark-driven, not locked)** — these are implementation
   parameters to set from footprint/latency benchmarks across supported OSes, not architectural
   decisions: adaptive spill threshold, explicit memory caps (`MAX_INFLIGHT`/`MAX_BODY_BYTES`/
   `MAX_ATTACHMENT_BYTES`/`MAX_DOCUMENT_SCANS`/`MAX_CONNECTIONS`/`MAX_BUFFER_BYTES`), cert-cache
   LRU size, connection-pool idle caps, and Go runtime knobs (`GOMEMLIMIT`/`GOGC`, per-platform
   memory-return `GODEBUG`) (§3.1, §3.5, §9).

---

## 13. Recommended implementation stack (researched)

Concrete, grounded defaults for the low-latency / low-memory goal. Verified against primary
sources (Sep 2026); the two "alternative" MITM libs are dead ends — **google/martian is archived
(read-only, Feb 2026)** and **AdguardTeam/gomitmproxy is deprecated**.

| Concern | Choice | Why |
|---|---|---|
| **MITM proxy engine** | **`elazarl/goproxy`** (v1.9.1, actively maintained) | Streams bodies by default; raw `io.Copy` splice for non-MITM CONNECT; per-CONNECT `HandleConnect` selects MITM-vs-splice. Buffers only what our handler reads. |
| **Transparent SNI split** (splice vs MITM without terminating TLS) | Borrow **`inetaf/tcpproxy`'s `sni.go`** pattern — `bufio.Peek` the ClientHello + stub `tls.Server` whose `Write` returns `io.EOF`, read SNI in `GetConfigForClient` | Decides route without decrypting. *Vendor/pin it* — no stable tag. Not needed if clients use explicit `CONNECT` (host is already in the line). |
| **CA + leaf keys** | **ECDSA P-256** for root and a **single shared leaf key** reused across hosts | ~9.5× cheaper signing than RSA-2048 and the leaf key signs on *every* handshake; shared key → per-host mint is one sub-ms CA signature, no keygen. |
| **Leaf cache** | SNI-keyed **LRU**, re-verify expiry on hit; validity ~24 h w/ negative `NotBefore`; pre-warm optional | Bounded RSS; sub-ms first-request cost makes pre-warm low-value. |
| **Upstream TLS/transport** | `ClientSessionCache = tls.NewLRUClientSessionCache(n)`; **`ForceAttemptHTTP2=true`**; `MaxIdleConnsPerHost` **~4–16 to start** (raise from measured concurrency); `IdleConnTimeout` ~60–90 s; ALPN consistent both legs | Resumption is off unless the cache is set; a custom `TLSClientConfig` silently disables h2; default `MaxIdleConnsPerHost=2` throttles reuse — but a high cap × many hosts = hundreds of idle conns on a low-end box, and h2 multiplexing means you need few. |
| **Normalizer representation** | **spans/refs into `body_ref`**, not a concatenated `prompt_text`; borrowed/slice-based, avoid Go-string conversion on the happy path | Removes a whole body-sized copy; the zero/min-copy fast path matters more than cert-signing micro-opts. |
| **Body/JSON parsing** | **`buger/jsonparser`** (byte-level, zero-alloc) + **`base64.NewDecoder`** chunked; fallback `encoding/json` `Decoder.Token()` | Extract the base64 attachment without a second full copy. Avoid `fastjson`/`simdjson-go` (materialize whole input; simdjson needs AVX2). |
| **Large-body spill** | **Adaptive**: 0–256 KB pooled RAM · 256 KB–2 MB benchmark RAM-vs-spill · >2 MB `os.CreateTemp`+`mmap` (`MADV_SEQUENTIAL`/`MADV_DONTNEED`) | Bounds *anonymous heap* growth — not "free RSS": mmap'd pages still count toward RSS when resident. Small-body spill syscalls dominate their latency, so keep them in RAM. Real disk, not tmpfs. Tune from benchmarks. |
| **Go runtime footprint** | Explicit caps (`MAX_INFLIGHT`/`MAX_BODY_BYTES`/…) are the real governor; `GOMEMLIMIT` = benchmark-tuned GC backstop (not a fixed 90%); Go memory-return / `GODEBUG` evaluated **per platform**; size-bucketed `sync.Pool`; watch RSS not VSS | Deterministic bounds keep footprint predictable; GOMEMLIMIT only backstops them; `madvdontneed` etc. are Linux-specific tuning, not portable locked design. |
| **Per-connection budget** | plan ~**16–32 KB per active TLS conn** (verify with pprof) | Bound total memory via concurrency + idle-pool caps + LRU cert cache; there's no per-conn buffer-size knob in `crypto/tls`. |

**Caveats to validate before locking:** confirm goproxy's plain-HTTP request-path streaming in
source; verify `buger/jsonparser` can stream *within* one huge value (it hands each value as a
contiguous slice, so chunk the base64 decode yourself); ECDSA-vs-RSA ratio is a well-known
ballpark, not a fresh 2026 benchmark; per-conn byte figure is derived from `crypto/tls` record
limits, not measured.
