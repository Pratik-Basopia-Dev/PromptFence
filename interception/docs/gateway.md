# PromptFence S0 — Gateway (Implemented Design)

**Status:** Implemented
**Parent:** [interception-enforcement-design.md](interception-enforcement-design.md)
**Scope:** the loopback capture gateway that makes the S0 pure core (`model`,
`normalize`, `enforce`) runnable end-to-end.

This document reflects what is actually built today. S0 and S1 run in **separate
processes**, communicating over a configurable transport (`shared_memory` default,
or `grpc` local/remote). The gateway depends only on the `Verdicter` interface;
the transport client (`transport.NewClient`) satisfies it and handles the
cross-process serialization/RPC behind that seam.

---

## 1. Responsibilities (invariants)

- **S0 never classifies.** S1 (the `Verdicter`) returns a `model.Verdict`; S0 only
  enforces its `Action` (allow / warn / redact / block).
- **Egress-only.** Upstream responses stream back to the client untouched.
- **Fail-closed.** Any failure to obtain or apply a verdict refuses the request;
  nothing is forwarded to the AI upstream on an error.
- **Loopback-only** gateway bind; **leak-free** logs and error bodies (never any
  prompt/attachment/token content).

## 2. Packages

```
model/       provider-agnostic types (InterceptRequest, Verdict, Span, …); data only
normalize/   parse an Anthropic/OpenAI body into zero-copy text spans + attachment refs
enforce/     pure functions producing bytes: RewriteBody (REDACT), BlockResponse (BLOCK), Notice (WARN)
config/      loads + validates promptfence.yaml (gateway settings only)
engine/      throwaway stub S1 (fixed rule set) so S0 runs end-to-end
gateway/     loopback reverse proxy: capture → normalize → Evaluate → enforce → forward
cmd/demo/    self-contained end-to-end demo of the whole request path in one process
```

### The seam

```go
// package gateway
type Verdicter interface {
    Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}
```

The gateway depends only on this interface. The transport client
(`transport.NewClient(cfg)`) satisfies it, handling cross-process serialization
and RPC (shared_memory or grpc) behind the seam. `engine.NewStub()` also satisfies
it directly for in-process testing.

## 3. Request lifecycle

```
client → gateway :listen
  → read body (bounded by max_body_bytes; over-limit → refuse)
  → normalize.Normalize(...)          # target detected from the upstream URL,
                                       # OpenAI-compatible fallback for local servers
  → Verdicter.Evaluate(ir) → Verdict  # S1 decides the Action
  → enforce:
      ALLOW  → forward body unchanged
      WARN   → forward body; attach sanitized X-PromptFence-Notice header
      REDACT → RewriteBody(spans) → forward rewritten body (empty spans → fail closed)
      BLOCK  → provider-native 403; upstream NEVER contacted
  → stream upstream response back untouched
```

The upstream client bounds dial / TLS-handshake / response-header time but has **no
total timeout**, so streamed responses (SSE) are not truncated. Hop-by-hop headers
are stripped in both directions.

## 4. Configuration (`promptfence.yaml`)

Validated at load (fail fast). See [promptfence.example.yaml](../promptfence.example.yaml)
for the full annotated schema. The key security validation: `gateway.listen` must
be loopback, so S0 never exposes the capture port off-device.

## 5. Fail-closed matrix

| Situation | Behavior |
|---|---|
| Body exceeds `max_body_bytes` | Refuse (413), do not forward |
| Known-target body unparseable | Refuse (400), do not forward |
| `Evaluate` errors (S1 unavailable) | Refuse (502), do not forward |
| Verdict = REDACT with invalid or empty spans | Refuse (502) — never forward a half- or un-redacted body |
| Verdict = BLOCK | Provider-native 403; upstream never contacted |
| Unknown / zero-value verdict action | Refuse (502) |
| Panic anywhere in the handler | Recovered → 500; nothing forwarded |

## 6. Testing

Unit + fuzz + security tests across all packages. Highlights: normalizer fuzzing,
OOB-span rejection in `enforce`, and the `cmd/demo` end-to-end run proving REDACT
scrubs the wire and BLOCK never reaches the upstream.

## 7. Out of scope for this package

The `gateway` package is only the **base-URL surface** (the reverse proxy a client
is pointed at explicitly). The other capture surfaces live in sibling packages and
reuse the same verdict core: the scoped MITM proxy + CA in [`mitm/`](../mitm/)
(hosted by [`cmd/pfproxy`](../cmd/pfproxy/)), and the cert-free browser/hooks/MCP
ingest in [`checksvc`](../checksvc/). The unified host
[`cmd/pfcapture`](../cmd/pfcapture/) starts whichever surfaces `capture.*` enables.
Still genuinely deferred: a document / streaming tier, attachment byte transfer to
S1, and the real detection engine (S1). The out-of-process transport
(shared_memory + grpc) is implemented behind the `Verdicter` seam.
