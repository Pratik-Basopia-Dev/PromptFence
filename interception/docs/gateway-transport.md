# PromptFence S0 — Gateway & Transport (Implemented Design)

**Status:** Implemented
**Date:** 2026-09-10
**Parent:** [interception-enforcement-design.md](interception-enforcement-design.md)
**Scope:** the I/O shell that makes the S0 pure core (`model`, `normalize`, `enforce`)
runnable — a loopback capture gateway, a config-driven S0↔S1 transport, and
a standalone stub-S1 host.

This document reflects what is actually built. It supersedes the earlier
"three-phase / protobuf / shared-memory / gRPC" transport plan; the decisions
that changed it are recorded in §8.

---

## 1. Responsibilities (unchanged invariants)

- **S0 never classifies.** The engine (S1) returns a `model.Verdict`; S0 only
  enforces its `Action` (allow / warn / redact / block).
- **Egress-only.** Upstream responses stream back to the client untouched.
- **Fail-closed.** Any failure to obtain or apply a verdict refuses the request;
  nothing is forwarded to the AI upstream on an error.
- **Loopback-only** gateway bind; **leak-free** logs and error bodies (never any
  prompt/attachment/token content).

## 2. Packages

Pure core (unchanged): `model`, `normalize`, `enforce`. (The `attach` reader was removed — see §9.)
I/O shell:

```
config/            loads + validates promptfence.yaml
wire/              length-prefixed binary framing + bounded codec (no reflection)
transport/         Verdicter seam + inprocess / net client / net server
engine/            throwaway stub S1 (stands in until real detection exists)
gateway/           loopback reverse proxy: capture → normalize → Evaluate → enforce → forward
cmd/promptfence/   the gateway process (graceful shutdown)
cmd/s1/            standalone stub-S1 host (exercises local/remote transports)
```

### The seam

```go
// package transport
type Verdicter interface {
    Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}
```

`transport.New(cfg, engine)` selects the implementation from config. Everything
above this interface is transport-agnostic; the gateway declares its own
structural `Verdicter` so it does not even import `transport`.

## 3. Transport modes

| mode | S1 location | transport |
|---|---|---|
| `inprocess` | same process (embedded / tests) | direct Go call, zero serialization |
| `local` | same device, separate process | wire codec over Unix socket (`unix:///path`) or **loopback** TCP (`tcp://127.0.0.1:port`), no TLS |
| `remote` | cloud | wire codec over **TLS** TCP, auth token and/or mTLS, WAN-tuned (deadlines, retry, keepalive) |

Connection model: the net client uses a **bounded connection pool**, one in-flight
request per connection, warm connections reused (keeps TLS sessions hot). A
connection that errors is discarded, never returned to the pool.

## 4. Wire protocol

A lean, dependency-free binary protocol used by both `local` and `remote`.

**Framing** (`wire/frame.go`): `magic("PF") | version | msgType | uint32 length | payload`.
`ReadFrame` validates magic/version and rejects any declared length above the
configured `max_frame_bytes` *before* allocating.

**Codec** (`wire/codec.go`): hand-rolled encode/decode for `InterceptRequest` and
`Verdict`. Security properties:
- No reflection; every length is checked against the bytes remaining, so a
  hostile/buggy peer cannot make the decoder read or loop out of proportion.
- Pre-allocation from an element count is capped (`capHint`) so a maxed count
  cannot amplify one frame into a huge allocation.
- The request body is decoded as a sub-slice of the per-frame buffer (no copy);
  retained fields (verdict replacements) are copied.

**Handshake:** the client sends `Hello{version, token}`; the server replies
`HelloAck{ok | unauthorized | version-mismatch}`. Tokens are compared in constant
time; an empty configured token disables auth (trusted local socket only).

**Messages:** `Hello`, `HelloAck`, `Request` (InterceptRequest), `Response`
(Verdict), `Error` (short, content-free).

## 5. Request lifecycle (gateway)

```
client → gateway :listen
  → read body (bounded by max_body_bytes; over-limit → refuse)
  → normalize.Normalize(...)          # target detected from the upstream URL,
                                       # OpenAI-compatible fallback for local servers
  → transport.Evaluate(ir) → Verdict  # S1 decides the Action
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

## 6. Configuration (`promptfence.yaml`)

One schema across platforms; validated at load (fail fast). See
[promptfence.example.yaml](../promptfence.example.yaml) for the full annotated schema.
Key security validations:

- `gateway.listen` must be loopback.
- `transport.local` TCP addresses must be loopback (Unix sockets are `0600`).
- `transport.remote` **requires** TLS, **forbids** `insecure_skip_verify`, and
  **requires** authentication (an auth-token env var and/or an mTLS client cert).

## 7. Fail-closed matrix

| Situation | Behavior |
|---|---|
| Body exceeds `max_body_bytes` | Refuse (413), do not forward |
| Known-target body unparseable | Refuse (400), do not forward |
| `transport.Evaluate` errors (S1 unreachable / timeout / auth / bad frame) | Refuse (502), do not forward |
| Verdict = REDACT with invalid or empty spans | Refuse (502) — never forward a half- or un-redacted body |
| Verdict = BLOCK | Provider-native 403; upstream never contacted |
| Unknown / zero-value verdict action | Refuse (502) |
| Panic anywhere in the handler | Recovered → 500; nothing forwarded |
| Malformed / oversized frame from S1 | Connection dropped; call fails closed |

## 8. Decisions that changed the earlier plan

- **Custom wire codec instead of gRPC/protobuf.** gRPC's dependency tree
  (HTTP/2 + protobuf runtime) conflicts with the product's low-footprint goal on
  low-end devices, and a hand-bounded decoder is safer for parsing
  attacker-influenceable S1 responses. All intended "cloud/gRPC" semantics
  (TLS/mTLS, auth, deadlines, retry, keepalive, receive bounds) are provided by
  the `remote` transport. The `Verdicter` seam keeps a gRPC implementation a
  drop-in later without touching S0.
- **Modes renamed** to `inprocess | local | remote` (was `local | grpc`), which
  more precisely names *where S1 runs* and *how it is reached*.
- **Shared memory deferred.** Bodies are bounded by `max_body_bytes`, so a single
  copy over a Unix socket is cheap; cross-platform shared memory was not worth its
  fragility. It can slot behind the `local` transport later without an interface
  change.

## 9. Out of scope (deferred, not gaps)

Real gRPC, shared-memory data plane, `EvaluateStream`/document tier, attachment
byte transfer to S1, CA/MITM proxy capture, CLI/IDE capture hooks, and the real
detection engine (S1). Reading attachment *bytes* is an S1-side concern and lives
with S1 when built; S0 only *records* attachment refs (in `model` + `normalize`),
so the earlier `attach` byte-reader helper was removed from S0 as premature staging.

## 10. Testing

Unit + integration + race + fuzz + security tests across all packages
(≈95% coverage). Highlights: codec fuzzing and truncate-at-every-offset decoding;
TLS/mTLS/auth round-trips; oversized-frame, malformed-frame, and OOB-span
rejection; timeout/cancellation; concurrent evaluation under `-race`; graceful
shutdown; and end-to-end gateway→local-transport→S1→enforce→upstream proving
REDACT scrubs the wire and BLOCK never reaches the upstream.
