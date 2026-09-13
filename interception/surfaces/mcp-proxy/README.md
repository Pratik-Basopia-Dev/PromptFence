# PromptFence MCP stdio Wrapper

A transparent JSON-RPC **stdio** man-in-the-middle for the Model Context
Protocol. The MCP client launches this wrapper **in place of** a real MCP
server (via `mcp.json`); the wrapper spawns the real server as a child and
shuttles messages between them, inspecting outbound tool-call / prompt content
against the local PromptFence S0 ingest endpoint and blocking on a block
verdict.

> **STATUS: scaffold — requires live integration testing; not covered by the Go
> unit suite.** The framing (newline-delimited JSON), the set of gated methods,
> and the block-response shape must be validated against your specific MCP
> client and downstream servers.

## What it does

```
client(stdin)  --> [inspect + gate] --> child server(stdin)
client(stdout) <-- [pass through]   <-- child server(stdout)
```

- Spawns the downstream server: `node index.js <server-command> [args...]`.
  Everything after `index.js` is the real server's command line.
- Inspects **client → server requests** whose method is content-bearing —
  `tools/call` and `prompts/get`. It concatenates the string leaves of
  `params.arguments` and checks them.
- All other traffic (initialize, `*/list`, notifications, and every
  server → client message) is **passed through unchanged**.
- Enforcement per verdict:
  - **allow** → forward the request to the downstream server.
  - **warn** → forward; the `notice` is logged to stderr (debug), not injected
    into the protocol stream.
  - **redact** → **blocked**. Byte-span redactions target the JSON body posted
    to ingest, not the live JSON-RPC message, so applying them safely is not
    possible here; per contract we fail closed.
  - **block** → the request is **not** forwarded; a JSON-RPC error response
    (`code -32001`, `message` = server reason) is returned to the client.
- **Fail-closed:** any ingest network error, timeout, non-200 (other than 403),
  or parse failure blocks the request. Unparseable client lines are dropped
  rather than forwarded opaquely.

## Ingest contract it depends on

- `POST http://127.0.0.1:8788/v1/promptfence/check` (loopback; port is
  `capture.ingest_listen` in `promptfence.yaml`).
- Headers: `Content-Type: application/json`, `X-PromptFence-Source: mcp`.
- Body: `{"model":"unknown","messages":[{"role":"user","content":"<text>"}]}`.
- Response: `{ "action", "reason", "notice", "redactions": [...] }`; HTTP 200
  for allow/warn/redact, 403 for block, all other statuses → fail-closed block.

Environment overrides:

- `PROMPTFENCE_INGEST_URL` (default `http://127.0.0.1:8788/v1/promptfence/check`)
- `PROMPTFENCE_TIMEOUT_MS` (default `3000`)
- `PROMPTFENCE_DEBUG` (`1` enables **metadata-only** stderr diagnostics — method
  names, verdict actions, byte counts; never prompt content)

## Install / enable

Edit your MCP client's `mcp.json` (Claude Desktop, Cursor, …) so the wrapper is
launched instead of the real server, passing the real server command as
arguments. See the runnable example at
[`../../example/mcp/`](../../example/mcp/) (config in `mcp.json`):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "node",
      "args": [
        "/home/ns-pbasopia/PromptFence/interception/surfaces/mcp-proxy/index.js",
        "npx", "-y", "@modelcontextprotocol/server-filesystem",
        "/home/ns-pbasopia/projects"
      ],
      "env": { "PROMPTFENCE_INGEST_URL": "http://127.0.0.1:8788/v1/promptfence/check" }
    }
  }
}
```

Then ensure the S0 capture host is running with the `mcp` surface enabled and
`capture.ingest_listen` bound to `127.0.0.1:8788`, and restart the MCP client.

## Requirements & limitations

- **Node.js only**, no npm dependencies, no build step. Uses the built-in
  `http` module for the loopback POST and `child_process.spawn` for the server.
- Assumes the MCP stdio transport is **newline-delimited JSON**. If a
  downstream client/server negotiates a different framing, the reader in
  `makeLineReader` must be adapted — validate this in live testing.
- The content extractor is deliberately broad (all string leaves of
  `params.arguments`). Tune `GATED_METHODS` / `extractText` if a server nests
  user content elsewhere.
- A blocked **notification** (no `id`) cannot be answered and is silently
  dropped, since JSON-RPC notifications have no response.

## Privacy & security

- Inspected content is sent only to the loopback ingest endpoint and is **never
  logged**. Debug diagnostics are metadata only.
- The downstream server's own stderr is inherited untouched so its logs still
  reach the client.
