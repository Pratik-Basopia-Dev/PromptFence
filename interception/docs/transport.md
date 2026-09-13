# PromptFence S0↔S1 Transport

S0 (gateway) and S1 (core) communicate over a **configurable transport** with two carriers:
**shared_memory** (default, local-only) and **grpc** (local or remote). Both serialize the
same protobuf wire schema ([`proto/s1.proto`](../proto/s1.proto)); the difference is the
carrier.

**Implementation:** [`transport/`](../transport/) package; config in
[`config/config.go`](../config/config.go); server host in [`cmd/s1/`](../cmd/s1/).

## Modes

Set `transport.mode` in `promptfence.yaml`:

- **`shared_memory`** (default) — local-only. Big payload bytes live in a file-backed `mmap`
  arena; a Unix-domain-socket (UDS) control channel carries only tiny fixed control frames.
  No payload copy across the socket; sub-millisecond latency for bounded bodies.

- **`grpc`** — protobuf over gRPC. Local via `unix://` UDS, or **remote** via `tcp://` with
  TLS/mTLS + authentication. Remote requires `tls.enabled=true`,
  `insecure_skip_verify=false`, and auth (`auth_token_env` or mTLS `cert_file`/`key_file`).

**Why two carriers?** Shared memory is fastest for local same-box S0↔S1; gRPC enables
deployment where S1 runs on a different machine (e.g., a dedicated detection host) with
mandatory TLS + auth.

## Configuration

Example (all keys with defaults shown):

```yaml
transport:
  mode: shared_memory                 # shared_memory | grpc

  shared_memory:
    control_socket: "unix:///run/promptfence/s1-control.sock"
    arena_path:     "/run/promptfence/s1-arena"
    slots: 8                          # max concurrent in-flight calls
    slot_bytes: 16777216              # must be >= gateway.max_body_bytes + envelope
    auth_token_env: ""                # optional; env var holding a shared token
    dial_timeout_ms: 2000
    call_timeout_ms: 5000

  grpc:
    address: "unix:///run/promptfence/s1.sock"   # unix:// | tcp://host:port
    auth_token_env: ""
    dial_timeout_ms: 5000
    call_timeout_ms: 5000
    keepalive_ms: 30000
    tls:
      enabled: false
      insecure_skip_verify: false     # MUST be false for tcp:// remote
      server_name: ""
      ca_file: ""
      cert_file: ""                   # set with key_file for mTLS
      key_file: ""
```

### Validation (fail-fast at load)

Implemented in [`config/config.go`](../config/config.go) `Validate()`:

- `mode` ∈ {`shared_memory`, `grpc`}; empty defaults to `shared_memory`.
- **shared_memory:**
  - `control_socket` scheme must be `unix://`.
  - `slots > 0`.
  - `slot_bytes >= gateway.max_body_bytes` plus envelope headroom.
  - `arena_path` required.
- **grpc:**
  - `address` scheme ∈ {`unix`, `tcp`}.
  - If `tcp` (remote):
    - `tls.enabled` **MUST** be `true`.
    - `insecure_skip_verify` **MUST** be `false`.
    - Authentication required: `auth_token_env`, **or** full mTLS (`tls.ca_file` + `cert_file` + `key_file`). A remote endpoint with an empty `auth_token_env` REQUIRES all three mTLS files; a cert without CA is rejected.
  - `cert_file` and `key_file` must be set together.

Invalid configs fail at startup (`config.Load` errors), never mid-request.

## Shared Memory Protocol

**Arena layout** (one backing file, `mmap`'d by both processes):

```
[ header ]   magic "PFSM" | version | slot_count | slot_bytes
[ slot 0 ]   request region (u32 len + bytes) | response region (u32 len + bytes)
[ slot 1 ]   ...
[ slot N-1 ]
```

- **Connection *i* owns slot *i*** — assigned at handshake. No shared allocator, no
  cross-connection contention. Max concurrency == `slots`.
- The S0 client keeps a bounded pool of `slots` UDS connections; each borrows its dedicated
  slot for the duration of one call and is returned to the pool after.

**Control channel (UDS):**

1. **Handshake:**
   - Client → `Hello{version, token}`
   - Server → `HelloAck{status, slot_index, arena_path}`
   - `status` ∈ {ok, unauthorized, version-mismatch}
   - Token compared constant-time; empty configured token disables auth (trusted local socket only).
   - Handshake is bounded by `dial_timeout_ms` so a peer that accepts and then stalls cannot hang startup forever.

2. **Per call:**
   - Client writes proto `InterceptRequest` bytes into slot *i*'s request region (with a u32 length prefix in the slot header).
   - Client sends one-byte signal `sigRequest` (value 1).
   - Server reads `sigRequest`, then reads the request from the arena slot (the u32 length in the slot header is bounds-checked ≤ `slot_bytes` before reading payload).
   - Server decodes from arena, evaluates, writes proto `Verdict` into the slot's response region (with u32 length prefix).
   - Server replies one-byte signal: `sigOK` (0) on success, `sigErr` (1) on error.
   - Client reads the signal; if `sigOK`, reads `Verdict` from arena slot.
   - A connection that hits an error or timeout mid-call is **discarded** (closed) and replaced with a freshly dialed connection; it is never recycled to avoid control-channel desync.

3. **Fail-closed:**
   - Every arena slot length (read from the slot's u32 header) is validated against `slot_bytes` before any arena access.
   - Oversized arena length > slot capacity, malformed signal, or I/O error → connection dropped, call errors → gateway 502.
   - Corrupted verdict (bad protobuf) → call errors → gateway 502.

**Portability:** [`transport/arena_unix.go`](../transport/arena_unix.go) (POSIX `mmap` via
`golang.org/x/sys/unix`) and [`transport/arena_windows.go`](../transport/arena_windows.go)
(`CreateFileMapping`/`MapViewOfFile` via `golang.org/x/sys/windows`). UDS (AF_UNIX) works
on Linux, macOS, and Windows 10+.

## gRPC Protocol

**Service** ([`proto/s1.proto`](../proto/s1.proto)):

```proto
service S1 {
  rpc Evaluate (InterceptRequest) returns (Verdict);
}
```

**Client** ([`transport/grpc_client.go`](../transport/grpc_client.go)):

- Dials `unix://` (local, TLS optional) or `tcp://` (remote, TLS + auth mandatory).
- Bounded dial/call timeouts + keepalive.
- Attaches auth token (from `auth_token_env`) as call metadata `authorization: Bearer <token>`.
- Maps nil/failed response or any RPC error → Go error → gateway 502.

**Server** ([`transport/grpc_server.go`](../transport/grpc_server.go)):

- Intercepts auth metadata; compares token constant-time (SHA-256); rejects missing/wrong.
- TLS: reads `tls.{ca_file, cert_file, key_file}` for mutual TLS if remote.
- Serves `Evaluate` RPC: calls the `Evaluator` seam (satisfied by `engine.Stub`).

**Fail-closed:** any dial failure, RPC error, decode error, or timeout → gateway 502.

## Fail-Closed Matrix

Both modes refuse the request (gateway 502) on any failure:

| Situation | Behavior |
|---|---|
| Client cannot dial / handshake fails | `NewClient` or `Evaluate` errors → 502 |
| Call timeout / context cancellation | `Evaluate` errors → 502 |
| **shared_memory:** oversized/malformed control frame or slot length | Connection dropped, call fails closed → 502 |
| **grpc:** RPC error, nil response, or decode error | `Evaluate` errors → 502 |
| **grpc remote:** TLS disabled or no auth configured | Config validation fails at load (never starts) |
| Arena/socket unreachable mid-run | `Evaluate` errors → 502 |

Off-box traffic exists **only** in `grpc` remote and is TLS + auth mandatory. Shared memory
is same-box only. Logs and errors remain content-free (short reasons only, never
prompt/attachment bytes).

## Usage

**S1 host:**

```sh
go run ./cmd/s1 -config promptfence.yaml \
  -log-level info \
  -log-file /var/log/promptfence/s1.log
```

`cmd/s1` accepts standard logging flags (see [`internal/logger/`](../internal/logger/)).

**S0 gateway:** constructs `transport.NewClient(cfg)` and passes it to `gateway.New` through
the structural `gateway.Verdicter` interface — the gateway never imports `transport`,
keeping the dependency one-directional.

**End-to-end:** run the S1 host (`cmd/s1`) and the capture host (`cmd/pfcapture`) as
two processes over `mode: shared_memory` and drive the four actions
(ALLOW/WARN/REDACT/BLOCK) across the real process boundary.

---

**Parent design:** [docs/superpowers/specs/2026-09-10-s0-s1-transport-shm-grpc-design.md](superpowers/specs/2026-09-10-s0-s1-transport-shm-grpc-design.md)  
**Architecture context:** [../../../docs/architecture.md](../../../docs/architecture.md) §9
