# PromptFence S0↔S1 — Wire Protocol Reference

**Status:** Implemented
**Scope:** the exact byte format spoken by the `local` and `remote` transports,
enough to implement an interoperable S1 server or a client in another language.

This is the *reference* for [wire/frame.go](../wire/frame.go) and
[wire/codec.go](../wire/codec.go). For the design rationale (why a custom codec
instead of gRPC/protobuf) see [gateway-transport.md](gateway-transport.md) §4, §8.
The `inprocess` transport is a direct Go call and uses none of this.

---

## 1. Framing

Every message is one frame with a fixed 8-byte header followed by a payload:

```
 0      1      2      3      4                8              8+len
+------+------+------+------+----------------+---------------+
| 'P'  | 'F'  | ver  | type | payload length | payload ...   |
| 0x50 | 0x46 | 0x01 |      | uint32 BE      | (len bytes)   |
+------+------+------+------+----------------+---------------+
```

| Field | Size | Value |
|-------|------|-------|
| magic | 2 | ASCII `"PF"` (`0x50 0x46`) |
| version | 1 | `0x01` (`ProtocolVersion`) |
| type | 1 | message type (§2) |
| length | 4 | payload byte count, **big-endian** uint32 |
| payload | *length* | message body (§3) |

**Reader rules** (`ReadFrame`): magic and version are validated first; a declared
`length` greater than the configured `max_frame_bytes` is rejected **before any
allocation**. A zero length is legal (empty payload).

---

## 2. Message types

| Type | Byte | Direction | Payload |
|------|------|-----------|---------|
| `MsgHello` | 1 | client → server | `Hello` |
| `MsgHelloAck` | 2 | server → client | `HelloAck` |
| `MsgRequest` | 3 | client → server | `InterceptRequest` |
| `MsgResponse` | 4 | server → client | `Verdict` |
| `MsgError` | 5 | server → client | `Error` (a short reason string; no request content) |

### Handshake

The client opens with `Hello{version, token}`; the server replies with a
`HelloAck` status byte:

| Status | Byte | Meaning |
|--------|------|---------|
| `AckOK` | 0 | authorized, proceed |
| `AckUnauthorized` | 1 | token missing/wrong |
| `AckVersionMismatch` | 2 | server does not speak this `version` |

Tokens are compared in constant time. An empty configured token disables auth
(trusted local socket only). After `AckOK`, the client sends one `MsgRequest` and
reads one `MsgResponse` (or `MsgError`) per exchange.

---

## 3. Payload encoding

### Primitives

| Primitive | Encoding |
|-----------|----------|
| `uvarint` | unsigned LEB128 (Go `binary.PutUvarint`) — lengths and counts |
| `varint` | signed zig-zag LEB128 (Go `binary.PutVarint`) — span offsets/lengths |
| `bytes` | `uvarint` length, then that many raw bytes |
| `str` | `uvarint` length, then that many UTF-8 bytes |

Fields are written back-to-back in the order listed below; there are no tags,
padding, or alignment. Decoding is positional — the reader must consume fields in
exactly this order.

### Hello (`MsgHello`)

```
uvarint  version
str      token
```

### HelloAck (`MsgHelloAck`)

```
1 byte   status        # exactly one byte; any other length is a decode error
```

### Error (`MsgError`)

```
str      message       # short, human-readable, content-free
```

### InterceptRequest (`MsgRequest`)

```
str      ID
str      Source         # e.g. "local_gateway"
str      Target         # "anthropic" | "openai" | "unknown"
str      Endpoint       # "chat" | "completion" | ...
str      Host
str      Path
str      Model
bytes    Body           # the raw provider request body

uvarint  len(PromptSpans)
repeat len(PromptSpans):
    varint  Span.Offset
    varint  Span.Len

uvarint  len(Attachments)
repeat len(Attachments):
    str     Name
    str     MIME
    str     Kind        # "inline_base64" | "path" | "external_url" | "unknown"
    varint  Span.Offset
    varint  Span.Len
    str     Path
    str     URL
```

Spans index into `Body` (`Body[Offset:Offset+Len]`). They are **not** range-checked
by the decoder — the server's `validateRequest` and `enforce.RewriteBody` bound them
against `Body` before use.

### Verdict (`MsgResponse`)

```
str      Action         # "allow" | "warn" | "redact" | "block"
str      Reason

uvarint  len(Redactions)
repeat len(Redactions):
    varint  Span.Offset
    varint  Span.Len
    bytes   Replacement  # empty ⇒ default marker "[REDACTED]"

uvarint  len(Findings)
repeat len(Findings):
    str     Category
    str     Rule         # metadata only — never raw matched content
```

---

## 4. Decoder safety invariants

The decoder parses attacker-influenceable bytes (a hostile or buggy S1), so it is
written to make malformed input cost `O(frame)`, never more:

- **Every length is checked against the bytes remaining.** A `str`/`bytes` length
  larger than what is left in the payload is an immediate `ErrDecode`, not a
  panic or an over-read.
- **Element counts are bounded before looping.** A slice count larger than the
  remaining byte count is rejected up front (each element costs ≥ 1 byte).
- **Pre-allocation is capped** (`capHint`, currently 1024). Even a legal-looking
  count cannot pre-size a huge slice from one small frame; `append` grows to the
  number of elements that actually decode.
- **Aliasing is deliberate and scoped.** `Body` is returned as a sub-slice of the
  per-frame buffer (no copy); fields that must outlive the buffer — decoded
  strings and `Replacement` bytes — are copied. Frame buffers are never pooled or
  reused, so aliasing is safe.

A malformed varint, a truncated payload, or an out-of-bounds length all surface as
`wire.ErrDecode`; the transport treats any such error as fail-closed.
