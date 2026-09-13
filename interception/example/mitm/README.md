# MITM example (native chat apps surface)

**Surface:** native chat apps that cannot be reconfigured · **Config key:**
`capture.mitm` · **Listener:** `127.0.0.1:8080` · **CA: required** (the only
surface that terminates TLS) · **Architecture:**
[`../../docs/native-chat-apps-interception.md`](../../docs/native-chat-apps-interception.md)

For apps with no browser extension, no MCP redirect, and no configurable base
URL, S0 falls back to a scoped HTTPS proxy: point the client at
`HTTPS_PROXY=http://127.0.0.1:8080`, trust the local root CA, and S0 decrypts
**only known provider hosts** (everything else tunnels through opaquely).

## Run it

1. Start the two processes (see [`../README.md`](../README.md)) with
   `capture.mitm` enabled.
2. Trust the local root CA once (the demo passes it to `curl` explicitly, so no
   system-store change is needed just to try it):

```sh
go run ./cmd/pfcapture -print-ca   # prints the ca-cert.pem path
```

3. Send a request through the proxy:

```sh
./demo.sh
```

`demo.sh` sends a `CONFIDENTIAL` prompt to `https://api.openai.com/...` via the
proxy. S0 terminates TLS with a CA-minted leaf, gets a **BLOCK**, and refuses —
the real OpenAI endpoint is never contacted, so this works offline.

> A non-provider host (e.g. `https://example.com`) sent through the same proxy
> is spliced through as an opaque TCP tunnel — never decrypted or inspected.
> To watch ALLOW / WARN / REDACT you need reachable upstream provider and a
> benign / `internal` / `sk-…` prompt, as in the gateway example.
