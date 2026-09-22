# Local Models Interception (base-URL surface)

**Surface:** Local model servers / config-URL apps · **Config key:** `capture.base_url`
· **Source tag:** `local_gateway` · **CA:** none (certificate-free)
**Parent:** [core-architecture.md](core-architecture.md)

The base-URL surface captures traffic to models that run **on the same device**
(Ollama `:11434`, LM Studio `:1234`, llama.cpp, vLLM, LocalAI, Jan, …) or to any
app that lets you set a custom base URL. The request goes to a **loopback
reverse-proxy over plain HTTP**: no TLS decrypt, no CA, no handshake — the
lowest-overhead capture path of all. The gateway inspects the request inline,
enforces the verdict, and forwards to the real endpoint itself (server-side
enforcement).

Implemented in the [`surfaces/gateway/`](../surfaces/gateway/) package.

---

## 1. Routing — point the client at the gateway

You put the gateway in front of the model's port (or the app's configured base
URL) using whichever knob the client exposes:

- bind the gateway on the model's port and move the real server to an internal
  port, **or**
- point the client at the gateway via its base-URL / env setting
  (`OLLAMA_HOST`, `OPENAI_BASE_URL`, …).

The gateway derives its upstream target once, at construction: `DetectTarget` on
the upstream hostname, and — because most local servers speak the
**OpenAI-compatible** schema — an **unknown host defaults to `TargetOpenAI`** so
the OpenAI parser applies. Its HTTP client bounds dial / TLS-handshake /
response-header time but sets **no overall timeout**, so streamed (SSE) responses
are never truncated.

---

## 2. Request lifecycle

`ServeHTTP` assigns a request id, installs a `recover()` (panic → refuse 500), and
runs `serve`:

1. **Admit** — take an in-flight slot (`gateway.max_inflight`, shared with the other
   HTTP surfaces) before a single body byte is buffered, waiting at most 2 s →
   `refuse(503, "too many requests in flight")`. The slot is released as soon as the
   upstream response headers arrive, so a slow stream does not hold it.
2. **Read** the body bounded by `max_body_bytes` (`internal/httpx.ReadBody`, shared
   with the other buffering surfaces: `http.MaxBytesReader` for the bound, plus a
   buffer pre-sized from a `Content-Length` clamped to the cap, so an 8 MiB body is
   one allocation instead of `io.ReadAll`'s ~14 doublings) — over-limit →
   `refuse(413)`.
3. **Normalize** — `normalize.Normalize(id, SourceLocalGateway, target, r.Host,
   r.URL.Path, body)`; parse error → `refuse(400, "request could not be
   inspected")`.
4. **Evaluate** — `g.v.Evaluate(ctx, ir)` across the `Verdicter` seam; error →
   `refuse(502, "policy engine unavailable")`.
5. **Enforce** on the action:
   - **ALLOW** → `forward(body, "")`.
   - **WARN** → `forward(body, Notice)` — attaches a sanitized `X-PromptFence-Notice`.
   - **REDACT** → empty spans → `refuse(502, "policy decision was incomplete")`;
     else `enforce.RewriteBody(&buf, body, redactions)` (error → `refuse(502,
     "redaction failed")`) then forward the rewritten bytes + notice.
   - **BLOCK** → `enforce.BlockResponse(target, reason)`: provider-native JSON,
     `X-PromptFence-Blocked: 1`, status 403 — **upstream never contacted**.
   - **unknown action** → `refuse(502, "unrecognized policy decision")`.

`forward` builds the upstream URL, copies headers, strips hop-by-hop headers, sets
the new `Content-Length`, does the upstream request (error → `refuse(502,
"upstream request failed")`), and **streams the response back untouched**
(egress-only). `refuse` always emits a content-free `{"error":{"message":"PromptFence:
…"}}` body with `X-PromptFence-Blocked: 1`.

---

## 3. Sequence

```mermaid
%%{init: {'theme':'base','themeVariables':{'darkMode':true,'primaryColor':'#2d2d2d','primaryBorderColor':'#ff6b6b','primaryTextColor':'#ff6b6b','lineColor':'#ff6b6b','textColor':'#ff6b6b','actorBkg':'#2d2d2d','actorBorder':'#ff6b6b','actorTextColor':'#ff6b6b','signalColor':'#ff6b6b','signalTextColor':'#ff6b6b','labelBoxBkgColor':'#2d2d2d','labelBoxBorderColor':'#ff6b6b','labelTextColor':'#ff6b6b','loopTextColor':'#ff6b6b','noteBkgColor':'#3a2d2d','noteTextColor':'#ffd0d0','noteBorderColor':'#ff6b6b','activationBkgColor':'#3a2d2d','activationBorderColor':'#ff6b6b'}}}%%
sequenceDiagram
    participant CL as Local client / app
    participant GW as gateway :8787
    participant NORM as normalize
    participant S1 as S1 (via S0 transport)
    participant ENF as enforce
    participant UP as Local model server

    CL->>GW: POST /v1/chat/completions (plain HTTP, loopback)
    GW->>GW: read body, bounded by max_body_bytes (over-limit → 413)
    GW->>NORM: Normalize(id, local_gateway, target, host, path, body)
    NORM-->>GW: InterceptRequest | error → refuse 400
    GW->>S1: Evaluate(ctx, ir)
    S1-->>GW: model.Verdict | error → refuse 502
    alt ALLOW
        GW->>UP: forward body unchanged
        UP-->>GW: response
        GW-->>CL: stream response untouched
    else WARN
        GW->>UP: forward body + X-PromptFence-Notice
        UP-->>GW: response
        GW-->>CL: stream response untouched
    else REDACT
        GW->>ENF: RewriteBody(body, spans) (empty spans → refuse 502)
        ENF-->>GW: rewritten body
        GW->>UP: forward rewritten body + notice
        UP-->>GW: response
        GW-->>CL: stream response untouched
    else BLOCK
        GW->>ENF: BlockResponse(target, reason)
        GW-->>CL: 403 provider-native error + X-PromptFence-Blocked (upstream NEVER contacted)
    end
```

---

## 4. Why enforce for local models

Even when the model never leaves the box, enforcement keeps policy and audit
uniform: secrets/PII should not land in local model logs or prompt caches, and
some "local" front-ends still relay to cloud. The pipeline is identical to every
other surface — the only differences are the `local_gateway` source tag, the
plain-HTTP loopback transport, and the OpenAI-compatible default parser.

---

## 5. Configuration & fail-closed

- Enabled by `capture.base_url` (default on); `cmd/pfcapture` starts
  `gateway.New(...)` on `gateway.listen` (default `127.0.0.1:8787`), validated as
  loopback at config load.
- Resource bounds (`gateway.*`, all shared with the other HTTP surfaces):
  `max_conns` accepted connections per listener, `max_inflight` concurrently
  buffered bodies, `max_body_bytes` per body. Streaming responses are relayed with
  a fixed 32 KiB buffer and an explicit flush per chunk, so an SSE reply is
  incremental and its size never enters the memory budget.
- Fail-closed matrix (from `serve`): 503 over `max_inflight` · 413 over-limit body ·
  400 unparseable known-target body · 502 `Evaluate` error · 502 empty/failed
  REDACT · 502 unknown action · 502 upstream request failure · 500 recovered panic.
  Nothing reaches the model on any of these.

See [core-architecture.md](core-architecture.md) §3–§6 for the shared pipeline and
fail-closed matrix.
