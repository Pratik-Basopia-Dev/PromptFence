# S0 Transport — Implementation Decisions (Phase 2/3 realized)

**Status:** Implemented
**Date:** 2026-09-10
**Supersedes the "three phases" framing of** [2026-09-09-s0-gateway-transport-design.md](2026-09-09-s0-gateway-transport-design.md)
**for the transport layer.** The lifecycle, fail-closed table, and "S0 never
classifies" rule from that document still hold.

These decisions were made autonomously to complete a production-grade S0, guided
by the stated priorities: existing design, existing contracts, security, low
latency / low footprint, and simplicity.

## 1. One wire format, not gRPC

The design named "gRPC" for the cloud/remote transport. We implement the
remote transport over a **lean, custom length-prefixed binary codec** instead of
`google.golang.org/grpc`.

**Why:**
- **Footprint.** The product's paramount constraint is low footprint on low-end
  devices. gRPC pulls in an HTTP/2 stack + protobuf runtime — a large dependency
  tree and binary. A hand-written codec adds zero third-party dependencies.
- **Security.** Decoding attacker-influenceable S1 responses with a codec that
  does no reflection and bounds every length against the remaining buffer is
  safer than a general-purpose deserializer.
- **Uniformity.** The same codec serves both the on-device (`local`) and
  cloud (`remote`) transports; only the dial strategy and TLS differ.

**Intent preserved.** Everything the design wanted from "grpc mode" is provided
by the `remote` transport: TLS (and mTLS), per-request auth token, per-call
deadlines, retry with backoff, TCP keepalive, and a hard receive bound.

**Reversibility.** The `transport.Verdicter` interface is the only thing S0
depends on. A gRPC implementation can be dropped in later without touching the
gateway, enforcement, or normalization.

## 2. Three modes

| mode | S1 location | transport |
|---|---|---|
| `inprocess` | same process (embedded / tests) | direct Go call, zero serialization |
| `local` | same device, separate process | framed codec over Unix socket (`unix:///path`) or loopback TCP (`tcp://127.0.0.1:port`), no TLS |
| `remote` | cloud | framed codec over **TLS** TCP, auth token, WAN-tuned |

`inprocess` replaces the old Phase-1 "local (in-process)". `local` and `remote`
replace the old "local IPC" and "grpc" respectively.

## 3. Shared memory deferred

The design proposed a shared-memory data plane for zero-copy of large bodies.
We defer it: bodies are already bounded by `gateway.max_body_bytes` (default
8 MiB), so a single copy over a Unix socket is cheap and predictable, and
cross-platform shared memory (POSIX `shm_open` vs Windows file mapping) is
fragile relative to its benefit here. If large-document profiling later shows a
need, it slots in behind the same `local` transport without an interface change.

## 4. Connection model

The net client uses a **bounded connection pool** (one in-flight request per
connection). This is simpler and correct versus multiplexing request IDs over a
shared connection, keeps warm TLS sessions hot for low latency, and bounds
resource use. Connections that error are discarded, never returned to the pool.

## 5. Fail-closed, everywhere

Any transport error, auth failure, malformed/oversized frame, decode error,
unknown verdict action, or invalid redaction span resolves to a refusal — the
request is never forwarded to the AI. The remote transport rejects a plaintext
(non-TLS) configuration: WAN traffic must be encrypted.
