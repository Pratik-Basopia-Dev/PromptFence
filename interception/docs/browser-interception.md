# Browser Interception (Web AI)

**Surface:** Web AI · **Config key:** `capture.browser` · **Source tag:** `browser`
· **CA:** none (certificate-free)
**Parent:** [core-architecture.md](core-architecture.md)

The browser surface captures prompts typed into web AI apps (ChatGPT, Claude.ai,
…) **in the page, pre-send**, checks them against S1 through the shared ingest
endpoint, and enforces the verdict client-side. No TLS is terminated and no CA is
trusted: the extension reads the prompt where it is already plaintext — in the
`fetch` the page is about to make.

Client artifacts live under [../surfaces/browser-ext/](../surfaces/browser-ext/).

---

## 1. Three-world design

A browser extension can read page JavaScript state, apply enforcement, and talk to
loopback — but no single execution context is allowed to do all three. The
extension is therefore split across three worlds, each with the minimum privilege
for its job:

| File | World | Privilege | Role |
|---|---|---|---|
| `inpage.js` | MAIN (page) | sees page `window` | **Enforcement point** — wraps `window.fetch`, extracts the prompt, rewrites/blocks the request |
| `content.js` | isolated content script | `postMessage` bridge + DOM | Relays prompt to the worker; renders the notice banner |
| `background.js` | service worker | **only** holder of the `127.0.0.1` host permission | POSTs to `checksvc`; the only code that reaches loopback |

The prompt travels MAIN → isolated → worker → `checksvc`, and the verdict travels
back the same chain. Splitting it this way means the page context never holds the
loopback permission and the loopback caller never runs in the page.

---

## 2. What is captured and where the request POSTs

`inpage.js` wraps `window.fetch` and only engages on **POST** requests whose URL
matches a known provider's *send* pattern (`PROVIDERS` map):

- **ChatGPT** (`chatgpt.com`, `chat.openai.com`): URL contains `/backend-api/` +
  `conversation`; extracts the last user message from `content.parts`.
- **Claude** (`claude.ai`): URL matches `/completion`, `/append_message`, or
  `/retry_completion`; extracts the top-level `prompt`.

Everything else (GETs, non-send POSTs, other hosts, empty prompt) is forwarded
untouched. When there *is* a prompt, the worker POSTs an **OpenAI-shaped** body to
the shared ingest endpoint so the S0 normalizer can parse it:

```
POST http://127.0.0.1:8788/v1/promptfence/check
  Content-Type: application/json
  X-PromptFence-Source: browser
  X-PromptFence-Target: openai | anthropic        (per host; omitted if unknown)
  X-PromptFence-Host:   <page host>
  { "model": "unknown", "messages": [ { "role": "user", "content": "<prompt>" } ] }
```

`targetForHost` maps ChatGPT → `openai` and `claude.ai` → `anthropic`. The 3 s
`REQUEST_TIMEOUT_MS` (worker) and 6 s bridge timeout (`inpage.js`) both **fail
closed to BLOCK** on expiry.

---

## 3. Sequence

```mermaid
%%{init: {'theme':'base','themeVariables':{'darkMode':true,'primaryColor':'#2d2d2d','primaryBorderColor':'#ff6b6b','primaryTextColor':'#ff6b6b','lineColor':'#ff6b6b','textColor':'#ff6b6b','actorBkg':'#2d2d2d','actorBorder':'#ff6b6b','actorTextColor':'#ff6b6b','signalColor':'#ff6b6b','signalTextColor':'#ff6b6b','labelBoxBkgColor':'#2d2d2d','labelBoxBorderColor':'#ff6b6b','labelTextColor':'#ff6b6b','loopTextColor':'#ff6b6b','noteBkgColor':'#3a2d2d','noteTextColor':'#ffd0d0','noteBorderColor':'#ff6b6b','activationBkgColor':'#3a2d2d','activationBorderColor':'#ff6b6b'}}}%%
sequenceDiagram
    participant U as User (web AI page)
    participant IP as inpage.js (MAIN)
    participant CT as content.js (isolated)
    participant BG as background.js (worker)
    participant CS as checksvc :8788
    participant S1 as S1 (via S0 transport)
    participant UP as Provider API

    U->>IP: submit prompt (page calls window.fetch)
    IP->>IP: POST + isSend(url)? extract prompt (empty → forward untouched)
    IP->>CT: postMessage {__pfDir:"req", text, host}
    CT->>BG: chrome.runtime.sendMessage {type:"pf-check", text, host}
    BG->>CS: POST /v1/promptfence/check (X-PromptFence-Source: browser)
    CS->>S1: normalize.Normalize → Evaluate(ctx, ir)
    S1-->>CS: model.Verdict
    CS-->>BG: 200 {action, reason, notice, redactions:[{offset,len}]} | 403 block
    Note over BG: non-200/non-403, timeout, runtime error → failClosed (BLOCK)
    BG-->>CT: verdict
    CT->>CT: announce() banner (warn/redact/block, allow silent)
    CT-->>IP: postMessage {__pfDir:"res", verdict}
    alt allow / warn
        IP->>UP: forward the real request
    else redact
        IP->>UP: forward request with provider.rewrite(body, redactedText)
        Note over IP: null/inconsistent rewrite → AbortError (fail closed)
    else block
        IP--xU: throw DOMException("AbortError") — request never sent
    end
```

---

## 4. Client-side enforcement

Because `checksvc` is **verdict-only** (it returns the action and redaction
**spans**, never prompt text), enforcement happens entirely in the browser:

- **`background.js`** interprets the HTTP response: `403` → parse the block
  verdict; any non-200 status, timeout, or `chrome.runtime.lastError` →
  `failClosed()` returns `{action:"block"}`. For a `redact` verdict it calls
  `redactPromptFromBody`, applying the server's byte-offset spans to the body it
  posted **right-to-left**, re-parsing, and extracting `messages[0].content`; any
  inconsistency fails closed.
- **`content.js`** renders the user-visible notice (`announce`) — a banner
  for warn/redact/block, silent for allow — and fails closed to BLOCK if the
  worker returns no verdict.
- **`inpage.js`** applies the decision to the actual `fetch`: `allow`/`warn`
  forward the real request; `redact` forwards a new `Request` whose body is
  `provider.rewrite(bodyText, verdict.redactedText)` (a null rewrite → AbortError);
  `block` throws a `DOMException(..., "AbortError")` so the request is never sent.

This chain honors the core invariants: **fail-closed** at every hop (timeouts,
parse failures, missing verdicts all become BLOCK), **leak-free** (only the
prompt text needed for the check leaves the page, to loopback only), and
**never silent** (the banner surfaces every non-allow action).

---

## 5. Configuration & fail-closed

- Enabled by `capture.browser` (default on). `cmd/pfcapture` starts one shared
  `checksvc` when `capture.browser` **or** `capture.mcp` is enabled, gated by
  `AllowSource`; a `browser` request is refused `403 "capture source disabled"`
  if `capture.browser` is off.
- `checksvc` fails closed on a missing/unknown `X-PromptFence-Source` (400), a
  body over `max_body_bytes` (413), an unparseable body (400), an `Evaluate` error
  (502), and more than `gateway.max_inflight` bodies buffered at once (503) — each
  of which the extension treats as BLOCK. The 503 refusal carries an
  `action: "block"` body, so a client that reads only the verdict still fails
  closed rather than defaulting to allow.
- The loopback ingest port (`capture.ingest_listen`, default `127.0.0.1:8788`) is
  validated as loopback at config load.

See [core-architecture.md](core-architecture.md) §3–§6 for the normalize →
Evaluate → enforce pipeline and the shared fail-closed matrix.
