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

**How it fits together.** MCP clients speak JSON-RPC over stdio to an MCP
*server* they launch as a child process. PromptFence inserts itself by being
that child: the client launches the **wrapper** (`surfaces/mcp-proxy/index.js`),
and the wrapper launches the **real server**, passed as its arguments:

```
MCP client  <--stdio-->  PromptFence wrapper  <--stdio-->  real MCP server
                                |
                                +--POST /v1/promptfence/check--> checksvc :8788
```

The wrapper forwards every JSON-RPC message both ways untouched **except**
`tools/call`: it extracts the call's arguments, asks `checksvc` for a verdict,
and on BLOCK answers the client with a JSON-RPC error (`-32001`) so the call
**never reaches the real server**.

### 2a. Smoke test (no real server, no client)

```sh
./example/mcp/run.sh
# => {"jsonrpc":"2.0","id":1,"error":{"code":-32001,
#     "message":"PromptFence: request contains a confidential marker",...}}
```

Pipes a `tools/call` containing `CONFIDENTIAL` through the wrapper (with `cat` as
an inert stand-in server) and shows the `-32001` block. Swap the content for a
benign string and `cat` echoes it back (ALLOW):

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/tmp/x","content":"hello world"}}}' \
  | node surfaces/mcp-proxy/index.js cat
```

### 2b. End-to-end with a REAL MCP server (no GUI client needed)

Here the "client" is a scripted stdio session and the server is the real
`@modelcontextprotocol/server-filesystem` (fetched on demand by `npx`). This
exercises the full protocol: `initialize` → `tools/list` → `tools/call`.

Create a sandbox the server is allowed to write to, and a session file:

```sh
mkdir -p /tmp/pf-mcp-sandbox
cat > /tmp/pf-mcp-session.jsonl <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"pf-test-client","version":"0.0.1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/tmp/pf-mcp-sandbox/leak.txt","content":"this memo is CONFIDENTIAL"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/tmp/pf-mcp-sandbox/ok.txt","content":"hello world, nothing sensitive"}}}
EOF
```

Run the session through the wrapper wrapping the real server:

```sh
node surfaces/mcp-proxy/index.js \
  npx -y @modelcontextprotocol/server-filesystem /tmp/pf-mcp-sandbox \
  < /tmp/pf-mcp-session.jsonl
```

What you get back (order varies; wrapper replies to the blocked call itself):

```text
id:1  initialize    -> real server handshake (serverInfo: secure-filesystem-server)
id:2  tools/list    -> the real server's tool list (read_file, write_file, …)
id:3  write leak.txt (CONFIDENTIAL) -> {"error":{"code":-32001,...}}   BLOCKED
id:4  write ok.txt  (benign)        -> {"result":{..."Successfully wrote"...}}  ALLOWED
```

**The decisive proof** — check the sandbox:

```sh
ls /tmp/pf-mcp-sandbox/
# ok.txt        <- the allowed write reached the real server
# (no leak.txt) <- the blocked write never reached it
```

The blocked `tools/call` produced no file because PromptFence answered the client
directly and never forwarded it. The corresponding `pfcapture` log line shows
`action":"block"`.

### 2c. Real GUI client: VS Code (Copilot Agent mode) on Windows, service in WSL2

This is the setup on this machine: **VS Code runs on the Windows host**, while
the PromptFence service, `node`, and the wrapper all live in **WSL2
(Ubuntu-20.04)**. The trick: VS Code launches an MCP server as a *Windows*
process, so we must make it run the command *inside WSL* via `wsl.exe`. Then
everything — the wrapper, the real server, and the `127.0.0.1:8788` service —
shares the WSL network namespace and Linux paths.

**Prerequisites (in WSL):** the two service processes from §0 are running.

**Step 1 — create a sandbox the server may write to (in WSL):**

```sh
mkdir -p /tmp/pf-mcp-sandbox
```

**Step 2 — add the MCP server to VS Code.** Create `.vscode/mcp.json` in your
workspace (or run **MCP: Open User Configuration** from the Command Palette for a
global one). Use `wsl.exe` as the command so the whole chain runs in WSL:

```json
{
  "servers": {
    "filesystem-guarded": {
      "type": "stdio",
      "command": "wsl.exe",
      "args": [
        "-d", "Ubuntu-20.04", "-e",
        "node",
        "/home/ns-pbasopia/PromptFence/interception/surfaces/mcp-proxy/index.js",
        "npx", "-y", "@modelcontextprotocol/server-filesystem",
        "/tmp/pf-mcp-sandbox"
      ]
    }
  }
}
```

Notes:

- Paths are **Linux/WSL** paths (that's where the process runs), not Windows paths.
- No `env` block is needed — the wrapper defaults to
  `http://127.0.0.1:8788/v1/promptfence/check`, and inside WSL that reaches the
  service directly.
- `-d Ubuntu-20.04` pins the distro; drop it to use your default. `wsl.exe -e`
  already sees `/usr/local/bin` on PATH, so bare `node`/`npx` resolve.

**Step 3 — start it.** VS Code shows a **Start** action above the server entry
in `mcp.json` (or run **MCP: List Servers → Start**). Confirm it's running with
**MCP: List Servers**; if it fails, click **Show Output** for the server log.

**Step 4 — use it in Copilot Chat.** Open Chat, switch the mode selector to
**Agent**, and confirm the tools appear (the 🛠️ tools icon lists
`filesystem-guarded`). Then try both cases:

- **Blocked:** *"Create the file `/tmp/pf-mcp-sandbox/leak.txt` with the content
  `this memo is CONFIDENTIAL`."* → the `write_file` tool call is refused by
  PromptFence (`-32001`); the model reports the tool errored and **no file is
  created**.
- **Allowed:** *"Create `/tmp/pf-mcp-sandbox/ok.txt` with the content `hello
  world`."* → forwarded to the real filesystem server; the file appears.

**Step 5 — verify (in WSL):**

```sh
ls /tmp/pf-mcp-sandbox/     # ok.txt present, leak.txt absent
```

and the `pfcapture` log shows `action":"block"` for the blocked call.

> **Verified invocation:** the exact command VS Code runs was tested end-to-end
> from Windows into WSL —
> `wsl.exe -d Ubuntu-20.04 -e node .../mcp-proxy/index.js npx -y @modelcontextprotocol/server-filesystem /tmp/pf-mcp-sandbox` —
> blocking the CONFIDENTIAL write (no file) and allowing the benign write.
>
> **If VS Code is connected to WSL via Remote-WSL** (bottom-left shows
> `WSL: Ubuntu-20.04`), MCP servers already run *inside* WSL — drop the
> `wsl.exe`/`-d`/`-e` wrapper and use `"command": "node"` with the same Linux
> args.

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
