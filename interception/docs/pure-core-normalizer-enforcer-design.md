# PromptFence — S0 Pure Core: Data Model + Normalizer + Enforcer (Component Design)

**Status:** Implemented
**Date:** 2026-09-07
**Parent:** [interception-enforcement-design.md](interception-enforcement-design.md)
**Scope:** the first, pure-logic slice of S0 — turn a captured request body into a
provider-agnostic `InterceptRequest` (with zero-copy spans + attachment refs), and apply a
`Verdict` (`ALLOW / WARN / REDACT / BLOCK`) to produce the bytes that go on the wire.

This slice has **no network, no TLS, no OS trust stores, no gRPC**. It is `body []byte` in →
bytes out. That seam is exactly where the five capture surfaces (base-URL gateway, scoped
MITM proxy, and the cert-free browser/hooks/MCP ingest) plug in.

---

## 1. Goals & non-goals

**Goals**
- Provider-agnostic `InterceptRequest` and `Verdict` types (parent §5, §8).
- Normalize **Anthropic Messages** and **OpenAI chat/completions** bodies into spans — no
  concatenated `prompt_text`, no Go-string conversion on the happy path (parent §5).
- Capture **attachments** so no traffic is missed: inline/copy-pasted images (base64 in the
  body) as spans, plus path- and URL-referenced attachments.
- **Record** attachments (as refs into the body) so no traffic is missed. Reading the
  attachment *bytes* is an S1-side concern and is deferred to the S1 slice; S0 keeps only
  the zero-copy refs, so memory stays O(body).
- Enforce a verdict: streaming span-rewrite for REDACT, synthesized provider-style error for
  BLOCK.
- **Simple, heavily-commented, robust** code (the author is new to Go, from C++). Standard
  library `testing`, ~100% coverage, native fuzz on the parsers.

**Non-goals (deferred to later slices, explicitly)**
- TLS/CA manager, MITM proxy engine, base-URL gateway, cert-free ingest endpoint + clients.
- gRPC/shared-memory client to S1 Core (this slice defines the *types* crossing that seam,
  not the transport).
- `mmap`/disk-spill tiering for >2 MB bodies, `sync.Pool` buffer reuse, `GOMEMLIMIT`/`GOGC`
  tuning, backpressure caps (parent §9, §12.8 — these are benchmark-tuning, not correctness).
- Large-document async / progress lifecycle (parent §6).
- Populating `Path` attachments from a client-side hook (the *model* supports it now; the
  hook capture layer is a later slice).

---

## 2. Package layout

```
go.mod                        module github.com/promptfence/s0   (Go 1.26)
model/     model.go           types only; no dependencies on other packages
normalize/ normalize.go       Normalize(): host→target, dispatch, endpoint class
           anthropic.go       Anthropic Messages parser (text spans + attachments)
           openai.go          OpenAI chat/completions parser (text spans + attachments)
enforce/   enforce.go         RewriteBody (REDACT), BlockResponse (BLOCK), Notice (WARN)
```

Dependencies: `normalize` and `enforce` import `model`. Only third-
party dependency is **buger/jsonparser** (byte-level, zero-alloc JSON scanning). Everything
else is standard library. Files are kept small and single-purpose so each is testable and can
be held in context at once.

---

## 3. Data model (`model` package)

```go
// Action is the enforcement decision returned by S1 Core.
type Action string
const (
    ActionAllow  Action = "allow"
    ActionWarn   Action = "warn"
    ActionRedact Action = "redact"
    ActionBlock  Action = "block"
)

// Source, Target, EndpointClass are string-typed enums: readable in logs, cheap to compare.
type Source string
const (
    SourceLocalGateway Source = "local_gateway" // base-URL surface (reverse-proxy gateway)
    SourceProxy        Source = "proxy"          // MITM surface
    SourceBrowser      Source = "browser"        // browser-extension ingest
    SourceHook         Source = "hook"           // coding-tool hook ingest
    SourceMCP          Source = "mcp"            // MCP-proxy ingest
    SourceIDE          Source = "ide"            // legacy (vscode-ext); retained for compatibility
    SourceCLI          Source = "cli"            // legacy; retained for compatibility
)
type Target string
const (
    TargetAnthropic Target = "anthropic"
    TargetOpenAI    Target = "openai"
    TargetUnknown   Target = "unknown"
)
type EndpointClass string
const (
    EndpointCompletion EndpointClass = "completion"
    EndpointChat       EndpointClass = "chat"
    EndpointDocument   EndpointClass = "document"
)

// Span is a byte range into a buffer. End() == Offset+Len. Zero-copy: it points at bytes we
// already hold, it does not copy them.
type Span struct { Offset, Len int }

// AttachmentKind records how the attachment bytes are reached.
type AttachmentKind string
const (
    AttachInlineBase64 AttachmentKind = "inline_base64" // base64 inside Body (copy-pasted image)
    AttachPath         AttachmentKind = "path"          // local file, read directly from disk
    AttachExternalURL  AttachmentKind = "external_url"  // remote ref; S0 does not fetch it
    AttachUnknown      AttachmentKind = "unknown"       // shape we didn't recognize — never dropped
)

type AttachmentRef struct {
    Name string
    MIME string
    Kind AttachmentKind
    Span Span   // inline_base64: where the base64 bytes live in Body (also unknown, when in-body)
    Path string // path: local file path
    URL  string // external_url: remote reference
}

// InterceptRequest is the single provider-agnostic structure S1 sees.
type InterceptRequest struct {
    ID          string
    Source      Source
    Target      Target
    Endpoint    EndpointClass
    Host, Path  string
    Body        []byte          // body_ref: THE single buffer; spans/attachments index into it
    PromptSpans []Span          // byte range of each user/system text run
    Attachments []AttachmentRef
    Model       string          // params passthrough; drives endpoint classification
}

type Redaction struct {
    Span        Span   // range in Body to replace
    Replacement []byte // substitute bytes; empty ⇒ default marker ("[REDACTED]")
}
type FindingMeta struct { Category, Rule string } // metadata only — never raw content
type Verdict struct {
    Action     Action
    Redactions []Redaction
    Reason     string
    Findings   []FindingMeta
}
```

The model has no logic beyond `Span.End()` and enum constants, so it is trivially correct and
imported by everyone without cycles.

---

## 4. Normalizer (`normalize` package)

**Entry point**

```go
// Normalize parses a captured request into an InterceptRequest. `target` may be TargetUnknown
// to auto-detect from host, or set explicitly (e.g. a local-model gateway forcing the OpenAI
// parser, parent §4.1). It never panics on hostile input; malformed bodies return an error so
// the caller can fail-closed (parent §10).
func Normalize(id string, src model.Source, target model.Target, host, path string, body []byte) (model.InterceptRequest, error)
```

- **Target detection:** if `target == TargetUnknown`, map host → target (`api.anthropic.com`
  → anthropic, `api.openai.com` → openai; otherwise stays unknown). An explicit `target`
  overrides detection.
- **Dispatch:** anthropic/openai targets go to their parser; unknown target → no spans, no
  error (S1/policy decides what to do with an unknown LLM-shaped body, parent §5).
- **Parsing** uses buger/jsonparser. Its returned value slices **alias `body`**, so a span is
  derived from the sub-slice's position within `body`. Deriving that offset correctly is the
  one subtle point in this package and is **pinned by tests** that assert
  `body[span.Offset:span.End()]` equals the expected text. (If the safe offset derivation
  proves unreliable, the fallback is jsonparser's returned end-offset arithmetic — decided
  during TDD, verified by the same assertions.)
- **Endpoint class:** simple explicit rule for this slice — a legacy/completion path →
  `completion`, otherwise `chat`. Real per-target mapping is a parent open item (§12.7);
  large-document detection is deferred with the async lifecycle.

**Text spans collected**
- **Anthropic:** top-level `system` (string, or array of `{type:"text", text}` blocks) +
  each `messages[i].content` that is a string, or its `{type:"text", text}` blocks.
- **OpenAI:** each `messages[i].content` that is a string, or its `{type:"text", text}`
  parts.

**Attachments collected (don't-miss-any-traffic rule)**
- **Anthropic** `content` blocks of `type:"image"`/`type:"document"`:
  - `source.type == "base64"` → `AttachInlineBase64`, `Span` = the `source.data` base64
    bytes, `MIME` = `source.media_type`.
  - `source.type == "url"` → `AttachExternalURL` (or `AttachPath` when the URL scheme is
    `file://`).
- **OpenAI** `content` parts of `type:"image_url"` (and file parts):
  - `image_url.url` starting `data:<mime>;base64,` → `AttachInlineBase64`, `Span` = the
    base64 payload, `MIME` from the data URI.
  - `http(s)://…` → `AttachExternalURL`; `file://…` → `AttachPath`.
- **Any attachment-shaped block that isn't recognized** → recorded as `AttachUnknown` with
  its in-body `Span`, so nothing is silently dropped; policy/S1 can fail-closed on it.

**Robustness:** a `FuzzNormalize` native fuzz test asserts the parser never panics and never
returns a span/attachment range outside `body`, for arbitrary input.

---

## 5. Attachment reader — deferred to S1

The normalizer only *records* attachment refs (stays pure); it never reads attachment bytes.
Reading those bytes (base64-decode an inline payload, `os.Open` a path ref, refuse to fetch a
remote URL) is what a detector needs, so it belongs with **S1**, not S0. An earlier S0-side
`attach.Open()` streaming reader was built and then removed as premature staging — S0 gains
nothing from it until S1 exists to consume the stream. When S1 is built, the reader lands
there with the streaming/`mmap` memory rules (parent §5, §12.8) applied at that point.

What S0 keeps is the guarantee that **nothing is missed**: every attachment — inline base64,
path, external URL, or an unrecognized-but-attachment-shaped block — is captured as an
`AttachmentRef` with enough information (kind + span/path/url) for S1 to resolve later.

---

## 6. Enforcer (`enforce` package)

Pure functions producing bytes; the transport layer (later slice) does the socket I/O.

```go
// RewriteBody streams `body` to w, substituting replacement bytes at each redaction span.
// Peak memory is O(buffer), not O(body) (parent §7). Redactions must be in-bounds and
// non-overlapping; otherwise it errors before writing anything wire-visible.
func RewriteBody(w io.Writer, body []byte, redactions []model.Redaction) error

// BlockResponse returns an HTTP status + provider-native JSON error body for a BLOCK.
func BlockResponse(target model.Target, reason string) (status int, jsonBody []byte)

// Notice returns the developer-facing text for WARN / REDACT (nil for ALLOW/BLOCK).
func Notice(v model.Verdict) string
```

- **ALLOW / WARN:** forward `Body` unchanged (caller `io.Copy`s it). WARN also surfaces
  `Notice`.
- **REDACT:** `RewriteBody` sorts redactions by offset, validates bounds + non-overlap, then
  walks the body once: copy `[cursor:span.Offset]`, emit the replacement, advance
  `cursor = span.End()`, finally copy the tail. Replacement bytes are **JSON-string-escaped**
  (escape `"`, `\`, control chars) so the rewritten body stays a valid provider payload — this
  makes the parent §7 "stays valid" guarantee real. Default marker `[REDACTED]` when
  `Replacement` is empty. Works on inline base64 attachment spans too, since it rewrites
  arbitrary byte ranges in `Body`.
  - Findings on `path` / `external_url` attachments (nothing in `Body` to rewrite) resolve to
    WARN or BLOCK, not REDACT.
- **BLOCK:** `BlockResponse` builds the error with `encoding/json` (BLOCK is rare / off the
  hot path, so correctness beats micro-optimization). Shapes:
  - Anthropic: `{"type":"error","error":{"type":"...","message":"<reason>"}}`.
  - OpenAI: `{"error":{"message":"<reason>","type":"...","code":null}}`.
  - Unknown: a minimal `{"error":{"message":"<reason>"}}`.
  Status defaults to `403` (policy refusal). `encoding/json` handles reason escaping.

---

## 7. Testing (stdlib `testing`, ~100% coverage)

Table-driven tests per package; every error branch exercised; `go test -cover` as the gate.

- **model:** `Span.End()`; enum values compile/compare (thin, mostly covered transitively).
- **normalize:**
  - Anthropic: string content, `text` blocks, `system` as string and as blocks, multi-message,
    base64 image block, `url` image (external + `file://`), missing/empty fields, malformed
    JSON → error, unknown host → unknown target.
  - OpenAI: string content, `text` parts, multi-message, `data:` base64 image, `http(s)` and
    `file://` image URLs, malformed JSON → error.
  - Unrecognized attachment block → recorded `AttachUnknown` (proves nothing is dropped).
  - Every text/attachment case asserts `body[span.Offset:span.End()]` matches the expected
    substring (proves offset correctness).
  - `FuzzNormalize`: no panic, all spans/attachment ranges within `body`.
- **enforce:**
  - `RewriteBody`: 0 / 1 / N spans, adjacent spans, span at start, span at end, default marker
    vs supplied replacement, replacement needing JSON escaping, out-of-bounds & overlap →
    error; and the rewritten output **re-parses as valid JSON**.
  - `BlockResponse`: anthropic / openai / unknown shapes, reason escaping, status code.
  - `Notice`: warn / redact text; nil for allow / block.

---

## 8. Open questions carried forward (not blockers for this slice)
- Exact per-target endpoint→class mapping (parent §12.7).
- Client-side hook capture payload shape that populates `Path` attachments (later slice).
- Whether unknown-target LLM-shaped bodies get a best-effort generic parser (parent §5) or are
  passed opaque; this slice treats them as opaque (no spans), which is the safe default.
