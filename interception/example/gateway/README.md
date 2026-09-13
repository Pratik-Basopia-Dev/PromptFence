# Gateway example (base-URL redirect surface)

**Surface:** local model servers / config-URL apps · **Config key:**
`capture.base_url` · **Listener:** `gateway.listen` (default `127.0.0.1:8787`)
· cert-free · **Architecture:**
[`../../docs/local-models-interception.md`](../../docs/local-models-interception.md)

The gateway is an OpenAI-compatible **reverse proxy**: you point a tool's base
URL at `http://127.0.0.1:8787` instead of the real endpoint. S0 reads the
request body, gets a verdict, and enforces it inline before forwarding upstream
(`gateway.upstream` in `promptfence.yaml`). This is the "gateway" surface — same
mechanism as redirecting `OPENAI_BASE_URL` / an app's configurable API base.

## Run it

1. Start the two processes (see [`../README.md`](../README.md)).
2. Send a prompt through the proxy. The **BLOCK** case needs no upstream — the
   request is refused before the gateway ever dials `gateway.upstream`:

```sh
./demo.sh
```

`demo.sh` posts a `CONFIDENTIAL` prompt to `http://127.0.0.1:8787/v1/chat/completions`
and shows the `X-PromptFence-Blocked: 1` response — the upstream is never
contacted.

> To watch **ALLOW / WARN / REDACT** forwarded end-to-end, point
> `gateway.upstream` at a real OpenAI-compatible server (e.g. Ollama on
> `http://127.0.0.1:11434`) and swap the prompt in `demo.sh` for a benign one
> (ALLOW), one mentioning `internal` (WARN), or one containing an `sk-…` token
> (REDACT).
