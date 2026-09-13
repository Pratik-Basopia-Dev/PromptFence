# MCP example (MCP clients surface)

**Surface:** MCP clients (Claude Desktop, Cursor, …) · **Config key:**
`capture.mcp` · **Ingest:** `127.0.0.1:8788` · cert-free · **Architecture:**
[`../../docs/mcp-interception.md`](../../docs/mcp-interception.md)

The MCP client launches the PromptFence stdio wrapper
([`../../surfaces/mcp-proxy/`](../../surfaces/mcp-proxy/)) **in place of** a real
MCP server. The wrapper spawns the real server as a child, inspects outbound
`tools/call` / `prompts/get` content against the ingest endpoint, and returns a
JSON-RPC error on a block verdict.

## Run it (no MCP client needed)

The wrapper is a plain stdio JSON-RPC MITM, so you can drive it directly: pipe a
`tools/call` request through it with an inert downstream (`cat`) and watch the
block come back.

1. Start the two processes (see [`../README.md`](../README.md)) with
   `capture.mcp` enabled.
2. Run:

```sh
./run.sh
```

`run.sh` pipes a `tools/call` whose argument contains `CONFIDENTIAL` into the
wrapper. Expected output — a JSON-RPC error, and the request is never forwarded:

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"PromptFence: request contains a confidential marker",...}}
```

## Wire it into a real MCP client

Drop [`mcp.json`](mcp.json) into your client's config (adjust the absolute path
to `index.js` and the wrapped server command), then restart the client. It
launches the wrapper instead of the server; every `tools/call` is gated. See the
wrapper's own [README](../../surfaces/mcp-proxy/README.md) for the full contract.
