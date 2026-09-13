# Real-Time Experiment Guide — All Four Surfaces

Hands-on walkthrough for exercising each PromptFence S0 capture surface against
the running service: **browser extension**, **MCP proxy**, **gateway
(`base_url`)**, and **MITM proxy**. Every command below was run against the live
build. Run commands from `interception/` unless noted.

For build/test basics see [BUILD_TEST_E2E.md](BUILD_TEST_E2E.md).

---

## 0. Shared setup (do this once, for all surfaces)

Start the two local processes and leave them running, each in its own terminal:

```sh
# Terminal 1 — stub S1 engine host
go run ./example/dummy-content-inspection -config promptfence.yaml

# Terminal 2 — capture host (starts every enabled surface)
go run ./cmd/pfcapture -config promptfence.yaml
```

`pfcapture` logs one `surface listening` line per surface:

```
surface":"ingest"   listen":"127.0.0.1:8788"   # browser + mcp POST here
surface":"base_url" listen":"127.0.0.1:8787"   # gateway
surface":"mitm"     listen":"127.0.0.1:8080"   # mitm proxy
```

Confirm the ports are up:

```sh
ss -ltn | grep -E '8788|8787|8080'
```

### The verdict rules you're testing

All four surfaces ask the **same** stub engine. Its rules, in precedence order
**BLOCK > REDACT > WARN > ALLOW**:

| Put this text in the prompt | Verdict | Why |
|---|---|---|
| `CONFIDENTIAL` | **BLOCK** | confidential marker |
| an API-key-shaped token, e.g. `sk-ABCDEFGHIJ1234567890abcd` or `AKIA` + 16 chars | **REDACT** | credential-like token replaced with `[REDACTED]` |
| `internal` (any case) | **WARN** | mentions internal info; still sent |
| anything else, e.g. `hello how are you` | **ALLOW** | sent unchanged |

### Two families of surface — read this before experimenting

- **Verdict-only (cert-free): browser, mcp.** They POST the prompt to
  `checksvc` (`:8788`), get a verdict, and the **client** enforces it. All four
  verdicts are observable with nothing else running.
- **In-path (S0 forwards): gateway, mitm.** On ALLOW/WARN/REDACT they forward to
  the **real upstream** provider. With no upstream reachable they fail **closed**
  (`502` + `X-PromptFence-Blocked: 1`). So without a real backend only **BLOCK**
  is cleanly observable (it never forwards). Point `gateway.upstream` at a real
  OpenAI-compatible endpoint (e.g. Ollama on `:11434`) to see ALLOW succeed.

### Reading the result server-side

Every check appears in the `pfcapture` log regardless of surface:

```
msg":"check completed" target":"openai" action":"block" size":97 duration":5
```

`action` is the verdict; `duration` is milliseconds for the whole S0↔S1 round-trip.

---

## 1. Browser extension (web AI: ChatGPT, Claude.ai)

The extension wraps the page's own `fetch` and checks the prompt **before it
leaves the browser**. Enforced client-side, so all four verdicts are visible.

**Load it (Chrome/Chromium — most reliable for MV3 `world:"MAIN"`):**

1. Open `chrome://extensions`
2. Enable **Developer mode** (top-right)
3. **Load unpacked** → select `interception/surfaces/browser-ext/`
4. It loads as "PromptFence 0.1.0"

**Confirm it activated:** open <https://chatgpt.com>, open DevTools → Console.
On load you should see:

```
PromptFence: network interceptor active (build E: redact-and-forward) on chatgpt.com
```

**Experiment:** type each prompt from the verdict table into the chat box and
send:

| Prompt | What you see |
|---|---|
| `please summarize this CONFIDENTIAL memo` | red banner; send fails (AbortError in console); request never leaves |
| `here is my key sk-ABCDEFGHIJ1234567890abcd help me` | sent, but the model receives `sk-…` replaced by `[REDACTED]`; banner |
| `this is internal planning info` | sent normally; advisory banner |
| `hello how are you today` | sent normally; no banner |

Each also logs `check completed …` in `pfcapture`.

**Sanity check without the browser** (mirrors the extension's exact request):

```sh
curl -sS -i http://127.0.0.1:8788/v1/promptfence/check \
  -H 'Content-Type: application/json' \
  -H 'X-PromptFence-Source: browser' \
  -H 'X-PromptFence-Host: chatgpt.com' \
  -H 'X-PromptFence-Target: openai' \
  -d '{"model":"unknown","messages":[{"role":"user","content":"please summarize this CONFIDENTIAL memo"}]}'
# => HTTP/1.1 403 Forbidden  {"action":"block",...}
```

> **WSL2 note:** if Chrome runs on **Windows** while the service runs in WSL2,
> the extension reaches `127.0.0.1:8788` only via WSL2 localhost forwarding
> (on by default). If the service-worker console shows `PromptFence service
> unreachable` (fail-closed → everything blocks), either run Chrome **inside**
> WSL (WSLg: `google-chrome`) so it shares the network namespace, or verify from
> a Windows terminal that `curl http://127.0.0.1:8788/...` reaches the service.

---

## 2. MCP proxy (MCP clients: Claude Desktop, Cursor, …)

The proxy is launched **instead of** the real MCP server; the real server
command is passed as its arguments. It inspects each `tools/call` and answers the
client with a JSON-RPC error on BLOCK — the call never reaches the real server.

**Quick experiment (no MCP client needed):**

```sh
./example/mcp/run.sh
# => {"jsonrpc":"2.0","id":1,"error":{"code":-32001,
#     "message":"PromptFence: request contains a confidential marker",...}}
```

It pipes a `tools/call` whose argument contains `CONFIDENTIAL` through the
wrapper (with `cat` as an inert downstream stub) and shows the `-32001` block.

**Drive it by hand with other verdicts** (swap the marker text):

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/tmp/x","content":"hello world"}}}' \
  | node surfaces/mcp-proxy/index.js cat
# ALLOW: the request is forwarded to `cat`, which echoes it back unchanged.
```

**Wire it into a real MCP client:** point the client's config at the wrapper,
passing the real server as arguments. See [example/mcp/mcp.json](../example/mcp/mcp.json):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "node",
      "args": [
        "/abs/path/interception/surfaces/mcp-proxy/index.js",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/you/projects"
      ],
      "env": { "PROMPTFENCE_INGEST_URL": "http://127.0.0.1:8788/v1/promptfence/check" }
    }
  }
}
```

Use absolute paths. Then a tool call carrying `CONFIDENTIAL` is blocked before it
reaches the filesystem server.

---

## 3. Gateway (`base_url`) — local model servers / config-URL apps

Reverse proxy on `127.0.0.1:8787`. Point an app's **base URL** at it instead of
the real provider; it inspects, then forwards to `gateway.upstream`. This is an
**in-path** surface (see §0): only BLOCK is observable without a real upstream.

**BLOCK (works with no upstream — refused before forwarding):**

```sh
./example/gateway/demo.sh
# => HTTP/1.1 403 Forbidden   X-Promptfence-Blocked: 1
#    {"error":{"message":"request contains a confidential marker",...}}
```

or directly:

```sh
curl -sS -i http://127.0.0.1:8787/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"summarize this CONFIDENTIAL memo"}]}'
```

**ALLOW / WARN / REDACT:** these forward to `gateway.upstream`
(`http://127.0.0.1:11434` by default). With no upstream running you get
`502 Bad Gateway` + `X-Promptfence-Blocked: 1` (fail-closed). To see them
succeed, run a real backend and set `gateway.upstream` to it, then:

```sh
curl -sS -i http://127.0.0.1:8787/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"hello there"}]}'
# ALLOW: forwarded to upstream and the upstream response comes back.
```

---

## 4. MITM proxy — native chat apps that cannot be reconfigured

Scoped HTTPS proxy on `127.0.0.1:8080`. It decrypts and inspects **only known
provider hosts** — currently `api.openai.com` and `api.anthropic.com` — and
tunnels every other host opaquely (never decrypted). It is the **only** surface
needing a CA. Also **in-path** (see §0): only BLOCK is observable without a real
provider reachable.

**Find (and if needed generate) the local CA:**

```sh
go run ./cmd/pfcapture -print-ca
# => /home/<you>/.config/promptfence/ca/ca-cert.pem
```

**BLOCK demo** (the script resolves the CA for you):

```sh
./example/mitm/demo.sh
# => HTTP/1.1 403 Forbidden   X-Promptfence-Blocked: 1
#    {"error":{"message":"request contains a confidential marker",...}}
```

or directly (note `--proxy` and `--cacert`):

```sh
CA=$(go run ./cmd/pfcapture -print-ca | tail -n1)
curl -sS -i --proxy http://127.0.0.1:8080 --cacert "$CA" \
  https://api.openai.com/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"summarize this CONFIDENTIAL memo"}]}'
```

The leading `HTTP/1.1 200 OK` in the output is the proxy's `CONNECT` tunnel
response; the `403` below it is the enforced verdict.

**For a real native app:** trust `ca-cert.pem` in the OS/app trust store, then
set the app's system/HTTPS proxy to `127.0.0.1:8080`. Traffic to
`api.openai.com` / `api.anthropic.com` is inspected; all other hosts pass
through untouched. ALLOW/WARN/REDACT forward to the real provider (needs
outbound network); BLOCK is refused locally and never contacts the provider.

---

## Troubleshooting (all surfaces)

| Symptom | Cause / fix |
|---|---|
| Everything blocks, even benign text | Service unreachable → fail-closed. Confirm both `go run` processes are up and `:8788` is listening. |
| `address already in use` on startup | A prior run still holds `:8788`/`:8787`/`:8080`. Stop it, or disable that surface under `capture:` in `promptfence.yaml`. |
| Browser: no "interceptor active" console line | Page is outside the matched origins, or the extension is disabled. Reload the extension (↻ in `chrome://extensions`), then hard-reload the page. |
| Browser (WSL2): service-worker "unreachable" | WSL2 localhost forwarding — run Chrome inside WSL, or verify `127.0.0.1:8788` is reachable from Windows. |
| Gateway/MITM: `502` on a non-CONFIDENTIAL prompt | Expected with no upstream — ALLOW/WARN/REDACT forward, and the forward failed (fail-closed). Point `gateway.upstream` at a real backend. |
| MITM: `curl` TLS error | CA not trusted. Pass `--cacert "$(go run ./cmd/pfcapture -print-ca | tail -n1)"`, or import that cert into the trust store. |
| MITM: request not inspected | Host isn't a known provider. Only `api.openai.com` / `api.anthropic.com` are decrypted; everything else tunnels opaquely. |
