# PromptFence Browser Extension (Manifest V3)

Pre-send DLP enforcement for **web** AI apps. The extension intercepts the
"send prompt" gesture on supported sites, checks the pending prompt against the
local PromptFence S0 ingest endpoint, and enforces the verdict **before** the
prompt leaves the browser.

> **STATUS: scaffold — requires live integration testing; not covered by the Go
> unit suite.** The per-site DOM interception (composer selectors, submit
> buttons, resubmit path) is best-effort and will need tuning as each site's UI
> changes. See "Per-site tuning" below.

## Supported surfaces

- ChatGPT (`chatgpt.com`, `chat.openai.com`)
- Claude (`claude.ai`)
- Gemini (`gemini.google.com`)
- Microsoft Copilot (`copilot.microsoft.com`)
- Perplexity (`perplexity.ai`, `www.perplexity.ai`)

## What it does

- `content.js` runs on the supported origins. It hooks Enter-to-send and the
  send button in the **capture phase**, reads the composer text, and asks the
  service worker for a verdict.
- `background.js` (service worker) is the only component with host permission
  for `127.0.0.1`. It POSTs the prompt to the ingest endpoint and returns a
  normalized verdict.
- Enforcement:
  - **allow** → the native send is replayed unchanged.
  - **warn** → a banner shows `notice`, then the send is replayed.
  - **redact** → **blocked** with an advisory. A content script cannot safely
    apply the server's byte-span redactions (the offsets are into the JSON
    body we posted, not the live DOM), so per the ingest contract we fail
    closed and ask the user to remove the sensitive content.
  - **block** → the send is suppressed and `reason`/`notice` is shown.
- **Fail-closed everywhere:** any network error, timeout, non-200, malformed
  body, or missing service worker yields a BLOCK.

## Ingest contract it depends on

`POST http://127.0.0.1:8788/v1/promptfence/check` (loopback only; the port is
`capture.ingest_listen` in `promptfence.yaml`).

Request headers sent by this surface:

- `Content-Type: application/json`
- `X-PromptFence-Source: browser`
- `X-PromptFence-Target: openai|anthropic` (only when the host maps cleanly;
  omitted otherwise)
- `X-PromptFence-Host: <hostname>`

Request body (raw prompt wrapped OpenAI-style, per contract):

```json
{ "model": "unknown", "messages": [{ "role": "user", "content": "<prompt>" }] }
```

Response: `{ "action", "reason", "notice", "redactions": [{"offset","len"}] }`
with HTTP 200 for allow/warn/redact, 403 for block, and **any other status
treated as fail-closed BLOCK**.

## Install / enable

### Chrome / Edge (unpacked)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. **Load unpacked** → select this `browser-ext/` directory.
4. Ensure the PromptFence S0 capture host is running with the `browser` surface
   enabled and `capture.ingest_listen` bound to `127.0.0.1:8788`.

### Firefox (temporary, for testing)

1. Open `about:debugging#/runtime/this-firefox`.
2. **Load Temporary Add-on** → select `manifest.json` in this directory.
   (`browser_specific_settings.gecko` is already declared.)

## Per-site tuning

Each site's quirks live in the `SITES` map in `content.js`:

- `composer` — CSS selector for the editable input.
- `submitSelector` — CSS selector for the send button (used to replay a cleared
  send and as a click hook).

When a site ships a UI change, update that one entry. Known limitations:

- The allow/warn **resubmit** clicks the site's send button. If a site has no
  stable button selector, we fall back to a synthetic Enter keydown, which some
  frameworks ignore (they require a *trusted* event). Such sites need a
  site-specific resubmit path.
- Streaming/voice/attachment flows are not intercepted; only text composer
  submits are.

## Privacy & security

- Prompt text exists only in local variables and the message to the
  loopback-only service worker. **It is never logged.**
- Minimal permissions: `storage` plus host permission for the loopback ingest
  URL only.
- No external dependencies, no build step, vanilla JS.
