# MCP Interception (MCP clients)

**Surface:** MCP clients · **Config key:** `capture.mcp` · **Source tag:** `mcp`
· **CA:** none (certificate-free)
**Parent:** [core-architecture.md](core-architecture.md)

The MCP surface captures the content an MCP client (Claude Desktop, Cursor, …)
sends to an MCP **server** — tool-call arguments and prompt fetches — by inserting
a thin **stdio proxy** between the client and the real server. The proxy inspects
each gated JSON-RPC request against S1 through the shared ingest endpoint and
enforces the verdict before the line reaches the downstream server. No TLS, no CA:
the proxy reads the JSON-RPC stream where it is already plaintext.

Client artifacts live under [../surfaces/mcp-proxy/](../surfaces/mcp-proxy/).

---

## 1. How it inserts itself — the `mcp.json` redirect

An MCP client launches its servers from a config file (`mcp.json`). Instead of
pointing the client at the real server command, you point it at the proxy and pass
the real command as arguments. The proxy `spawn`s the downstream server and
shuttles newline-delimited JSON-RPC in both directions:

```
client stdio  ⇄  mcp-proxy (index.js)  ⇄  spawned real MCP server stdio
```

- **client → server** lines pass through `onClientLine`: non-JSON is dropped
  (fail-closed); non-gated methods are forwarded verbatim; **gated** methods are
  checked before forwarding.
- **server → client** lines pass through `onServerLine` verbatim (egress-only —
  S0 inspects requests, not responses).

**Gated methods** (`GATED_METHODS`): `tools/call` and `prompts/get`. A
`pendingChecks` guard keeps the child's stdin open until in-flight checks drain, so
no gated line races ahead of its verdict.

---

## 2. What is captured and where it POSTs

For a gated request, `extractLeaves` (in `redact.js`) collects the **writable
string leaves** of `params.arguments` (or `params`), skipping structural keys
(`name`, `uri`, `mimeType`). Those leaves are joined with `\n` into one `text`
blob (empty → forward without a check). The proxy then POSTs an **OpenAI-shaped**
body to the shared ingest endpoint:

```
POST http://127.0.0.1:8788/v1/promptfence/check      (PROMPTFENCE_INGEST_URL overrides)
  Content-Type: application/json
  Content-Length: <n>
  X-PromptFence-Source: mcp
  X-PromptFence-Target: openai        (always — so the ingest normalizer parses the body)
  { "model": "unknown", "messages": [ { "role": "user", "content": "<joined leaves>" } ] }
```

`TARGET` is always `openai` (the joined-leaf blob is OpenAI-shaped, not
provider-specific). `TIMEOUT_MS` defaults to 3000; a non-200 **and** non-403
response fails closed.

---

## 3. Sequence

```mermaid
%%{init: {'theme':'base','themeVariables':{'darkMode':true,'primaryColor':'#2d2d2d','primaryBorderColor':'#ff6b6b','primaryTextColor':'#ff6b6b','lineColor':'#ff6b6b','textColor':'#ff6b6b','actorBkg':'#2d2d2d','actorBorder':'#ff6b6b','actorTextColor':'#ff6b6b','signalColor':'#ff6b6b','signalTextColor':'#ff6b6b','labelBoxBkgColor':'#2d2d2d','labelBoxBorderColor':'#ff6b6b','labelTextColor':'#ff6b6b','loopTextColor':'#ff6b6b','noteBkgColor':'#3a2d2d','noteTextColor':'#ffd0d0','noteBorderColor':'#ff6b6b','activationBkgColor':'#3a2d2d','activationBorderColor':'#ff6b6b'}}}%%
sequenceDiagram
    participant CL as MCP client
    participant PX as mcp-proxy (index.js)
    participant SV as real MCP server (spawned)
    participant CS as checksvc :8788
    participant S1 as S1 (via S0 transport)

    CL->>PX: JSON-RPC line (stdin)
    alt non-JSON
        PX--xPX: drop (fail closed)
    else non-gated method
        PX->>SV: forward verbatim
    else gated (tools/call | prompts/get)
        PX->>PX: extractLeaves(params) → join("\n") → text (empty → forward)
        PX->>CS: POST /v1/promptfence/check (X-PromptFence-Source: mcp, Target: openai)
        CS->>S1: normalize.Normalize → Evaluate(ctx, ir)
        S1-->>CS: model.Verdict
        CS-->>PX: 200 {action, reason, notice, redactions:[{offset,len}]} | 403 block
        Note over PX: non-200/non-403, timeout → fail closed (respondBlocked)
        alt allow
            PX->>SV: forward line
        else warn
            PX->>SV: forward line + log notice
        else redact
            PX->>PX: rewriteWithRedactions(msg, leaves, text, spans)
            PX->>SV: forward line with "[REDACTED]" spliced into leaves
            Note over PX: null/inconsistent mapping → respondBlocked
        else block / default
            PX-->>CL: JSON-RPC error code -32001 "PromptFence: ..."
        end
    end
    SV-->>CL: server→client lines pass through verbatim
```

---

## 4. Client-side enforcement & redaction mapping

`checksvc` returns only the action + redaction **spans** (byte offsets into the
posted body), so the proxy applies them itself:

- **allow** → forward the original line.
- **warn** → forward the line and log the notice.
- **redact** → `rewriteWithRedactions` maps the server's **body byte-spans** back
  to **leaf code-unit spans** (`mapBodySpansToText` rebuilds the JSON-escaped form
  the server saw and rejects offsets that land mid-escape or mid-multibyte
  character → fail closed), then splices `REDACTION_MARKER` (`[REDACTED]`) into the
  affected leaves and forwards the rewritten line. A null/inconsistent mapping
  becomes a block.
- **block / unknown** → `respondBlocked` emits a JSON-RPC error to the client
  (`code: -32001`, `message: "PromptFence: …"`, `data.promptfence.action`); the
  line never reaches the downstream server. Notifications (no `id`) are silently
  dropped rather than answered with an error.

The span-mapping logic is the trickiest part of the whole surface — it round-trips
UTF-8 byte offsets (what the server measured) into JavaScript code-unit offsets
(what the proxy must edit) — and is covered by a dedicated unit-test suite
(`redact.test.js`), fail-closed on any inconsistency.

---

## 5. Configuration & fail-closed

- Enabled by `capture.mcp` (default on). `cmd/pfcapture` starts one shared
  `checksvc` when `capture.mcp` **or** `capture.browser` is enabled, gated by
  `AllowSource`; an `mcp` request is refused `403 "capture source disabled"` when
  `capture.mcp` is off.
- `checksvc` fails closed on a missing/unknown source (400), an over-limit body
  (413), an unparseable body (400), and an `Evaluate` error (502) — the proxy
  treats each as a block.
- Same shared loopback ingest port as the browser surface
  (`capture.ingest_listen`, default `127.0.0.1:8788`); the two surfaces differ
  only in the `X-PromptFence-Source` value.

### The wrapper's own knobs (env vars)

The wrapper is launched by the MCP client, not by `pfcapture`, so it is configured
by environment instead of `promptfence.yaml`. Every one of these is a resource
bound: the wrapper shares the user's laptop with the MCP server it wraps.

| Env var | Default | Bounds |
|---|---|---|
| `PROMPTFENCE_INGEST_URL` | `http://127.0.0.1:8788/v1/promptfence/check` | where verdicts come from; `http`/`https` only, anything else fails closed |
| `PROMPTFENCE_TIMEOUT_MS` | 3000 | one verdict request; on expiry the message is blocked |
| `PROMPTFENCE_MAX_LINE_BYTES` | 8 MiB | a single newline-free JSON-RPC line; past it the partial is dropped, never forwarded |
| `PROMPTFENCE_MAX_INFLIGHT` | 8 | concurrent checks. At this mark the client's stdin is **paused** (backpressure); at 8× it a gated request is refused with a JSON-RPC `-32001` rather than buffered |
| `PROMPTFENCE_DEBUG` | off | stderr diagnostics — metadata only (method, action, byte counts), never content |

Two further hard-coded ceilings: a verdict response over 1 MiB aborts the request
and fails closed (a wedged endpoint cannot stream this process to death), and the
wrapper never calls `process.exit` on downstream exit — it releases stdin and lets
Node flush, so a final reply is never truncated mid-write.

See [core-architecture.md](core-architecture.md) §3–§6 for the normalize →
Evaluate → enforce pipeline and the shared fail-closed matrix.
