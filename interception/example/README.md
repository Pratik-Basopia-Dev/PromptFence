# PromptFence S0 — examples

Runnable, end-to-end examples for each of the four capture surfaces, all driven
against the same throwaway engine so you can watch ALLOW / WARN / REDACT / BLOCK
happen on real traffic. Nothing here duplicates the product code — each surface
example points at the real client (`../surfaces/…`) or the real listener in
`cmd/pfcapture`.

## The two processes every example needs

Every example is the same two-process picture from
[`../docs/core-architecture.md`](../docs/core-architecture.md): the **capture
host** (`cmd/pfcapture`) captures traffic and asks an **engine** for a verdict
over the S0↔S1 transport. In these examples the engine is
[`dummy-content-inspection/`](dummy-content-inspection/) — a crude fixed rule
set, not the real S1.

Start both, from the `interception/` directory, using the same config:

```sh
# terminal 1 — the dummy engine (S1 stand-in)
go run ./example/dummy-content-inspection -config promptfence.yaml

# terminal 2 — the capture host (all four surfaces, loopback only)
go run ./cmd/pfcapture -config promptfence.yaml
```

## What the dummy engine decides

`dummy-content-inspection` runs [`engine.Stub`](../engine/stub.go). Its whole
rule set, in precedence order, is:

| Prompt contains…                        | Verdict  |
|-----------------------------------------|----------|
| `CONFIDENTIAL`                          | **BLOCK**  |
| an `sk-…` / `AKIA…` credential-shaped token | **REDACT** |
| `internal` (any case)                   | **WARN**   |
| anything else                           | **ALLOW**  |

Every surface example below uses these trigger words so you can see each verdict.

## The four surface examples

| Example | Surface | How it captures | Cert? |
|---------|---------|-----------------|-------|
| [`browser/`](browser/) | Web AI apps | Browser extension, POSTs to ingest `:8788` | no |
| [`mcp/`](mcp/)         | MCP clients | `mcp.json` stdio redirect, POSTs to ingest `:8788` | no |
| [`gateway/`](gateway/) | Local models / config-URL apps | Reverse-proxy base URL `:8787` | no |
| [`mitm/`](mitm/)       | Native chat apps | Scoped HTTPS MITM `:8080` | **yes** |

Read the per-surface architecture in [`../docs/`](../docs/); each example README
here is the minimal "run it and watch a verdict" walkthrough.
