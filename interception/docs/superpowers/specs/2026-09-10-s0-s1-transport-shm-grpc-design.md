# PromptFence S0↔S1 — Configurable Transport (Shared Memory + gRPC)

**Status:** Design (approved)
**Date:** 2026-09-10
**Parent:** [../../interception-enforcement-design.md](../../interception-enforcement-design.md) §8, and repo-root `docs/architecture.md` §9
**Supersedes:** the earlier custom-wire-codec transport (`transport/` + `wire/`), which was removed for diverging from this design.

## 1. Goal

Make the S0↔S1 boundary a **configurable transport** with two carriers:

- `shared_memory` — **default**, local-only. Big payload bytes live in a file-backed
  `mmap` arena; a Unix-domain-socket (UDS) control channel signals readiness.
- `grpc` — protobuf over gRPC. Local via UDS, or **remote** ("over cloud") via
  TCP + TLS/mTLS + auth token.

S1 becomes a **separate process** (`cmd/s1`) hosting the throwaway `engine.Stub`
until real detection exists. The gateway is unchanged: it still depends only on its
structural `gateway.Verdicter` interface.

**Non-goals (deferred):** the real detection engine (S1 stays a stub); a
document/streaming tier (`EvaluateStream`); attachment byte transfer to S1;
shared-memory across machines (shm is same-box only, by definition).

## 2. Invariants (unchanged from parent)

- **S0 never classifies** — it enforces the `Verdict.Action` S1 returns.
- **Fail-closed** — any transport failure (dial, timeout, decode, oversized frame,
  bad slot length) makes the client return an error, and the gateway refuses with
  502; nothing reaches the AI upstream.
- **Leak-free** — logs and error bodies never carry prompt/attachment/token bytes.
- **Local-first** — `shared_memory` never leaves the box; `grpc` remote is the only
  off-box path and is TLS + authentication mandatory.

## 3. Architecture

```
S0 (gateway) ──Verdicter──▶ transport client ──[carrier]──▶ cmd/s1 (engine.Stub)
                                                 carrier ∈ { shared_memory, grpc }
```

**One serialization, two carriers.** A single protobuf schema defines
`InterceptRequest` and `Verdict`. `model ↔ proto` conversion functions are shared by
both modes.

- **gRPC mode:** the proto message rides in a unary RPC.
- **shared_memory mode:** the *same* proto bytes are written into the shared arena;
  the UDS control channel carries only tiny fixed control frames. No second
  hand-rolled codec.

### Package layout

```
proto/            s1.proto + generated Go (committed); the wire schema for both carriers
transport/
  transport.go    NewClient(cfg) (gateway.Verdicter, error) ; Serve(cfg, engine) (S1 side)
  convert.go      model ↔ proto mapping (shared by both modes)
  grpc_client.go  grpc_server.go
  shm_client.go   shm_server.go     shm arena protocol + UDS control channel
  arena_unix.go   arena_windows.go  build-tagged mmap (golang.org/x/sys)
config/           transport config structs + validation (fail-fast at load)
cmd/s1/           the S1 host process (graceful shutdown, logging flags)
cmd/demo/         spawns cmd/s1 as a child and drives four samples across the boundary
gateway/          UNCHANGED — depends only on its structural Verdicter interface
```

New dependencies: `google.golang.org/grpc`, `google.golang.org/protobuf`,
`golang.org/x/sys`. The `.proto` is compiled with `protoc` (+ `protoc-gen-go`,
`protoc-gen-go-grpc`) and the generated Go is committed so `go build` needs no
codegen step.

## 4. The seam

```go
// package gateway (unchanged)
type Verdicter interface {
    Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

// package transport — Client has the same Evaluate shape, so it satisfies
// gateway.Verdicter structurally WITHOUT transport importing gateway (gateway
// must not import transport; keeping the dependency one-directional avoids a cycle
// and keeps gateway transport-agnostic).
type Client interface {
    Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
    io.Closer
}
func NewClient(cfg config.TransportConfig) (Client, error)            // S0 side
func Serve(cfg config.TransportConfig, e Evaluator) (io.Closer, error) // S1 side
```

`transport.NewClient` selects the implementation from `cfg.Mode`. The returned
`Client` is passed straight to `gateway.New`, which accepts it through its own
structural `Verdicter` interface. `Client` is also an `io.Closer` so the gateway
host can release the pool/connections on shutdown. `Evaluator` is the server-side
seam that `engine.Stub` satisfies.

## 5. Configuration

```yaml
transport:
  mode: shared_memory                 # shared_memory (default) | grpc

  shared_memory:                      # local-only
    control_socket: "unix:///run/promptfence/s1-control.sock"
    arena_path:     "/run/promptfence/s1-arena"   # backing file, mmap'd by both processes
    slots: 8                          # == max concurrent in-flight calls
    slot_bytes: 16777216              # per-slot capacity; must be >= max_body + envelope
    auth_token_env: ""                # optional; env var holding a shared token
    dial_timeout_ms: 2000
    call_timeout_ms: 5000

  grpc:
    address: "unix:///run/promptfence/s1.sock"    # unix:// (local) | tcp://host:port (remote)
    auth_token_env: ""
    dial_timeout_ms: 5000
    call_timeout_ms: 5000
    keepalive_ms: 30000
    tls:
      enabled: false
      insecure_skip_verify: false     # never true in production
      server_name: ""
      ca_file: ""
      cert_file: ""                   # client cert for mTLS (set with key_file)
      key_file: ""
```

### Validation (at load, fail fast)

- `mode` ∈ {`shared_memory`, `grpc`}; empty defaults to `shared_memory`.
- **shared_memory:** `control_socket` scheme must be `unix`; `slots > 0`;
  `slot_bytes >= gateway.max_body_bytes` plus envelope headroom (mirror the old
  frame-fits-body check); `arena_path` required.
- **grpc:** `address` scheme ∈ {`unix`, `tcp`}. If `tcp` (remote): `tls.enabled`
  **must** be true, `insecure_skip_verify` **must** be false, and authentication is
  required (`auth_token_env` set and/or an mTLS `cert_file`/`key_file` pair). If
  `unix` (local): TLS optional. `cert_file`/`key_file` must be set together.

Durations stay as `_ms` ints exposed via `time.Duration` accessors (existing style).

## 6. gRPC mode

```proto
service S1 { rpc Evaluate (InterceptRequest) returns (Verdict); }
```

`InterceptRequest`/`Verdict` proto messages mirror package `model` (spans as
`{offset,len}`, attachments, redactions, findings). Client:

- dials `unix://` (local, no TLS) or `tcp://` (remote, TLS/mTLS) with bounded
  dial/call timeouts and keepalive;
- attaches the auth token (from `auth_token_env`) as call metadata; the server
  compares it in constant time and rejects missing/wrong tokens;
- maps a nil/failed response or any RPC error to a Go error → gateway 502.

The whole (bounded) body travels inside the proto message; a copy over UDS/TCP is
acceptable for the prompt-sized bodies this path carries.

## 7. shared_memory mode

Local-only. Payload bytes never touch the socket; only tiny control frames do.

### Arena

One backing file, created by the S1 host, `mmap`'d by both processes. Layout:

```
[ header ] magic "PFSM" | version | slot_count | slot_bytes
[ slot 0 ] request region (u32 len + bytes) | response region (u32 len + bytes)
[ slot 1 ] ...
...
[ slot N-1 ]
```

- **Connection *i* owns slot *i***, assigned at handshake — no shared allocator,
  no cross-connection contention. Max concurrency == `slots`.
- The S0 client keeps a bounded pool of `slots` UDS connections; each borrows its
  dedicated slot for the duration of one call and is returned to the pool after.

### Control channel (UDS)

- **Handshake:** client → `Hello{version, token}`; server → `HelloAck{status, slot
  index, arena_path, geometry}`. `status` ∈ {ok, unauthorized, version-mismatch};
  token compared constant-time; empty configured token disables auth (trusted local
  socket).
- **Per call:** client writes proto request bytes into slot *i*'s request region and
  sends a control frame `{len}`; server reads `len` (bounds-checked ≤ `slot_bytes`),
  decodes from the arena, evaluates, writes proto `Verdict` into the response region,
  and replies `{len}`; client reads the verdict from the arena.
- **Fail-closed:** every declared length is validated against `slot_bytes` *before*
  any arena read. A malformed/oversized control frame drops the connection and the
  call fails closed.

### Portability

`arena_unix.go` (POSIX `mmap`/`munmap` via `golang.org/x/sys/unix`) and
`arena_windows.go` (`CreateFileMapping`/`MapViewOfFile` via
`golang.org/x/sys/windows`) expose one internal helper:

```go
func mmapFile(path string, size int) (buf []byte, closer io.Closer, err error)
```

UDS (AF_UNIX) is used for signaling on all three OSes (Linux, macOS, Windows 10+).
The arena file and socket are created with `0600` permissions; on Windows this is
best-effort via default ACLs plus a per-user private directory.

## 8. Fail-closed & security matrix

| Situation | Behavior |
|---|---|
| Client cannot dial / handshake fails | `NewClient` or `Evaluate` errors → gateway 502 |
| Call timeout / cancellation | Evaluate errors → gateway 502 |
| Oversized/malformed control frame or slot length | Connection dropped; call fails closed → 502 |
| gRPC remote without TLS or without auth | Rejected at config load (never starts) |
| Decode error (bad proto bytes) | Evaluate errors → gateway 502 |
| shm arena/socket unreachable mid-run | Evaluate errors → gateway 502 |

Off-box traffic exists only in `grpc` remote and is TLS + auth mandatory. shm is
same-box only. Logs and errors remain content-free (short reasons only).

## 9. cmd/s1 (S1 host)

A process that constructs `engine.NewStub()` and calls `transport.Serve(cfg, stub)`.
Flags mirror the gateway's logging flags; transport settings come from the same
`promptfence.yaml`. Graceful shutdown on SIGINT/SIGTERM: stop accepting, drain
in-flight calls, unlink the socket, unmap and remove the arena file.

## 10. Demo (real two-process)

`cmd/demo`:
1. writes a temp `promptfence.yaml` (mode `shared_memory`, temp `arena_path` + temp
   `control_socket`) and stands up the fake upstream;
2. spawns `cmd/s1` as a **child process** against that config and waits for the
   control socket to appear;
3. builds the gateway with `transport.NewClient(cfg)` and drives the four
   ALLOW/WARN/REDACT/BLOCK samples across the process boundary, printing what the
   upstream actually received;
4. tears the child down.

This proves the whole path across a real process split, with REDACT scrubbing the
wire and BLOCK never contacting the upstream.

## 11. Testing

- **Unit:** `model ↔ proto` round-trip; config validation (all invariants in §5);
  arena length/bounds checks; control-frame encode/decode.
- **Integration (both modes):** run the real `transport.Serve` in a **goroutine**
  over a real UDS + real `mmap` arena, with a real client in the same test process.
  This exercises serialization, the socket, and mmap — everything except the OS
  `fork`, which the transport layer is agnostic to. Assert ALLOW forwards, REDACT
  scrubs the secret before upstream, BLOCK never contacts upstream.
- **gRPC:** UDS round-trip; TCP + TLS/mTLS round-trip with self-signed certs;
  auth-token accept/reject; oversized message rejection.
- **Concurrency:** parallel `Evaluate` under `-race` (slots == pool size).
- **Cross-OS caveat:** development runs on Linux (WSL2). The Windows/macOS mmap
  paths are written behind build tags and verified by cross-compilation
  (`GOOS=windows go build`, `GOOS=darwin go build`); they receive **compile
  coverage and design review, not local runtime verification**. Runtime validation
  on Windows/macOS is a follow-up (CI runners or manual test on those OSes).

## 12. Impact on the existing tree

- **Restored/new:** `proto/`, `transport/`, `cmd/s1/`.
- **Changed:** `config/` gains the transport block + validation; `cmd/demo/` spawns
  a child S1; `promptfence.example.yaml` documents the transport block; READMEs and
  `docs/gateway.md` / architecture-note updated to say S0↔S1 is now shared_memory
  (default) or gRPC.
- **Unchanged:** `model/`, `normalize/`, `enforce/`, `engine/`, `gateway/`,
  `internal/logger/`.
