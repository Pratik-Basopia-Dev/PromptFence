# Cursor `beforeSubmitPrompt` equivalent (stub / wiring guide)

> **STATUS: scaffold — requires live integration testing; not covered by the Go
> unit suite.**

Cursor does **not** yet expose a general shell-hook analogous to Claude Code's
`UserPromptSubmit`. There is no supported, stable "run this command before my
prompt is sent" extension point in released Cursor at time of writing. This
document records the intended integration and provides a stub you can adapt the
moment such a hook lands (or if you drive Cursor through an MCP/agent path).

## The intended contract (`beforeSubmitPrompt`)

If/when Cursor exposes a pre-submit hook, wire it to the **same ingest contract**
as every other PromptFence surface:

- `POST http://127.0.0.1:8788/v1/promptfence/check`
- Header `X-PromptFence-Source: hook`
- Body (raw prompt, OpenAI-style):
  `{"model":"unknown","messages":[{"role":"user","content":"<prompt>"}]}`
- Verdict handling: allow → proceed; warn → proceed and surface `notice`;
  redact → **block** (a hook cannot safely apply byte-span redactions);
  block → reject and surface `reason`/`notice`.
- **Fail closed** on any network error, timeout, non-200, or parse failure.

The shell logic is identical to `claude-code-hook.sh` — that script is designed
to be reusable. If Cursor's hook passes the prompt as JSON on stdin, you can
often point Cursor directly at `claude-code-hook.sh`.

## Options available today

### Option A — MCP path (recommended, works now)

Route Cursor's tool/agent traffic through the PromptFence **MCP stdio wrapper**
(`../mcp-proxy/`). Configure the wrapper in Cursor's `mcp.json` in place of the
real MCP server. This inspects tool-call/prompt content with
`X-PromptFence-Source: mcp` and blocks on a block verdict. See
`../mcp-proxy/README.md`.

### Option B — Editor-side check (works now)

Use the PromptFence VS Code / Cursor extension (`../vscode-ext/`) to run
**PromptFence: Check Selection / Check Clipboard** before pasting a prompt into
Cursor's chat. This is a manual pre-check, not an automatic pre-submit gate.

### Option C — Future shell hook (stub)

When Cursor ships a pre-submit shell hook, register `claude-code-hook.sh` (or a
thin wrapper below). Example wrapper if Cursor passes the prompt as an argument
rather than JSON stdin:

```bash
#!/usr/bin/env bash
# cursor-prompt-shim.sh — adapt Cursor's arg-style invocation to the JSON-stdin
# contract that claude-code-hook.sh expects.
set -u
PROMPT="${1:-}"
# Re-wrap the raw prompt argument as the hook's stdin JSON payload.
printf '{"prompt":%s}' "$(printf '%s' "$PROMPT" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')" \
  | exec "$(dirname "$0")/claude-code-hook.sh"
```

Exit-code semantics to map (adjust to Cursor's eventual contract):

- `0` → allow (proceed)
- non-zero → block (reject; message on stderr)

## Verification checklist (once a hook exists)

1. Start the S0 capture host with the `hooks` surface enabled.
2. Submit a benign prompt → expect it to proceed.
3. Submit a prompt containing a policy-triggering secret → expect a block with
   the server's reason surfaced.
4. Stop the S0 host and submit again → expect a **fail-closed block** (proves
   the error path).
