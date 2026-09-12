# PromptFence Coding-Tool Hooks

Native hook scripts that gate prompts submitted from AI **coding tools**
(Claude Code, and — via the wiring notes — Cursor) through the local
PromptFence S0 ingest endpoint before they are sent to a model.

> **STATUS: scaffold — requires live integration testing; not covered by the Go
> unit suite.** The Claude Code hook follows the documented `UserPromptSubmit`
> I/O contract; verify against your installed Claude Code version. The Cursor
> path is documentation/stub only (see `cursor-hook.md`).

## Contents

- `claude-code-hook.sh` — Claude Code `UserPromptSubmit` hook (functional).
- `cursor-hook.md` — how to wire the Cursor `beforeSubmitPrompt` equivalent
  (Cursor has no shell hook yet; MCP/extension alternatives documented).

## What it does

`claude-code-hook.sh` reads the hook JSON payload on **stdin**, extracts
`.prompt`, POSTs it to the ingest endpoint with `X-PromptFence-Source: hook`,
and enforces the verdict via exit codes:

| Verdict  | Behavior                                                                 |
| -------- | ------------------------------------------------------------------------ |
| `allow`  | exit `0` — prompt proceeds unchanged.                                    |
| `warn`   | exit `0` — `notice` printed to stdout, prompt proceeds.                  |
| `redact` | exit `2` — **blocked**; a shell hook cannot safely apply byte-span redactions, so we fail closed per contract. |
| `block`  | exit `2` — prompt rejected; `reason`/`notice` printed to stderr.         |

**Fail-closed:** any network error, timeout, non-200 (other than 403 block),
missing `curl`, empty payload, or malformed verdict maps to exit `2` (block).

## Ingest contract it depends on

- `POST http://127.0.0.1:8788/v1/promptfence/check` (loopback; port is
  `capture.ingest_listen` in `promptfence.yaml`).
- Headers: `Content-Type: application/json`, `X-PromptFence-Source: hook`.
- Body: `{"model":"unknown","messages":[{"role":"user","content":"<prompt>"}]}`.
- Response: `{ "action", "reason", "notice", "redactions": [...] }`; HTTP 200
  for allow/warn/redact, 403 for block, all other statuses → fail-closed block.

Overridable via environment:

- `PROMPTFENCE_INGEST_URL` (default `http://127.0.0.1:8788/v1/promptfence/check`)
- `PROMPTFENCE_TIMEOUT_SECS` (default `3`)

`jq` is used when present for robust JSON handling; a pure-shell fallback runs
otherwise (install `jq` for correctness with multi-line / special-char prompts).

## Install into `~/.claude/settings.json`

1. Make the hook executable:

   ```bash
   chmod +x /home/ns-pbasopia/PromptFence/clients/hooks/claude-code-hook.sh
   ```

2. Register it as a `UserPromptSubmit` hook in `~/.claude/settings.json`
   (create the `hooks` block if absent). Use the **absolute path**:

   ```json
   {
     "hooks": {
       "UserPromptSubmit": [
         {
           "hooks": [
             {
               "type": "command",
               "command": "/home/ns-pbasopia/PromptFence/clients/hooks/claude-code-hook.sh"
             }
           ]
         }
       ]
     }
   }
   ```

3. Ensure the PromptFence S0 capture host is running with the `hooks` surface
   enabled and `capture.ingest_listen` bound to `127.0.0.1:8788`.

4. Restart Claude Code (or start a new session) so the hook is picked up.

## Verify

- Benign prompt → proceeds.
- Prompt with a policy-triggering secret → blocked, server reason on stderr.
- Stop the S0 host, submit again → **fail-closed block** (proves the error
  path).

## Privacy & security

- Prompt content is **never** logged or echoed. Only server-authored
  `reason`/`notice` text is surfaced.
- No external dependencies beyond `curl` (and optional `jq`). No build step.
