# S0 Pure Core (Data Model + Normalizer + Enforcer) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the pure-logic core of S0 — turn a captured AI request body into a provider-agnostic `InterceptRequest` (zero-copy spans + attachment refs), and apply a `Verdict` (ALLOW/WARN/REDACT/BLOCK) to produce the bytes that go on the wire.

**Architecture:** Four small packages with one responsibility each: `model` (types only), `normalize` (provider JSON → `InterceptRequest` via byte spans), `attach` (stream attachment bytes for S1), `enforce` (apply the verdict). No network, TLS, or gRPC — this is `body []byte` in → bytes out. Spans point into the original body so nothing is copied on the happy path, and REDACT is a single streaming pass over the body.

**Tech Stack:** Go 1.25, standard library only for tests (`testing`, table-driven, native fuzz). One third-party dependency: `github.com/buger/jsonparser` (byte-level, zero-alloc JSON scanning whose returned slices alias the input — that aliasing is what makes zero-copy spans possible).

## Global Constraints

- Module path: `github.com/promptfence/s0`. Go version floor: **1.25**.
- Only third-party dependency allowed in this slice: `github.com/buger/jsonparser`. Everything else stdlib.
- **Heavy comments** — the maintainer is new to Go (from C++). Explain Go idioms and any pointer/slice reasoning inline.
- **Simple and robust over clever.** No reflection, no code generation, no goroutines in this slice.
- **Zero-copy happy path:** spans are `{offset,len}` into the original `Body`; do not convert request bytes to Go strings except for short metadata (model, mime, type, url).
- **Never panic on hostile input.** Malformed bodies return an `error`; the caller fails closed.
- **Coverage target ~100%** via `go test -cover ./...`; every error branch must be exercised.
- Enum types are string-typed constants (readable in logs, cheap compares).

---

### Task 1: Scaffold module + `model` package (types)

**Files:**
- Create: `go.mod`
- Create: `model/model.go`
- Test: `model/model_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces (imported by every later task):
  - `model.Action` (`ActionAllow/Warn/Redact/Block`), `model.Source`, `model.Target` (`TargetAnthropic/OpenAI/Unknown`), `model.EndpointClass` (`EndpointCompletion/Chat/Document`).
  - `model.Span{Offset, Len int}` with method `End() int`.
  - `model.AttachmentKind` (`AttachInlineBase64/Path/ExternalURL/Unknown`), `model.AttachmentRef{Name, MIME string; Kind AttachmentKind; Span Span; Path, URL string}`.
  - `model.InterceptRequest{ID string; Source Source; Target Target; Endpoint EndpointClass; Host, Path string; Body []byte; PromptSpans []Span; Attachments []AttachmentRef; Model string}`.
  - `model.Redaction{Span Span; Replacement []byte}`, `model.FindingMeta{Category, Rule string}`, `model.Verdict{Action Action; Redactions []Redaction; Reason string; Findings []FindingMeta}`.

- [ ] **Step 1: Initialize the git repo and Go module**

This directory is not yet a git repo and has no `go.mod`. Create both so the TDD commit rhythm works.

Run:
```bash
cd /home/ns-pbasopia/Project/PromptFence
git init
go mod init github.com/promptfence/s0
go mod edit -go=1.25
```
Expected: `go.mod` created containing `module github.com/promptfence/s0` and `go 1.25`.

- [ ] **Step 2: Write the failing test**

Create `model/model_test.go`:
```go
package model

import "testing"

// TestSpanEnd verifies End() returns Offset+Len — the exclusive end index used
// everywhere we slice Body[span.Offset:span.End()].
func TestSpanEnd(t *testing.T) {
	tests := []struct {
		name string
		span Span
		want int
	}{
		{"zero", Span{Offset: 0, Len: 0}, 0},
		{"simple", Span{Offset: 10, Len: 5}, 15},
		{"offset only", Span{Offset: 7, Len: 0}, 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.span.End(); got != tt.want {
				t.Fatalf("End() = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestEnumValues pins the string values (they show up in logs/audit; changing
// them silently would be a breaking change).
func TestEnumValues(t *testing.T) {
	if ActionBlock != "block" || TargetAnthropic != "anthropic" || EndpointChat != "chat" {
		t.Fatalf("enum string values changed unexpectedly")
	}
	if AttachInlineBase64 != "inline_base64" {
		t.Fatalf("attachment kind value changed unexpectedly")
	}
}
```

- [ ] **Step 3: Run test to verify it fails**

Run: `go test ./model/`
Expected: FAIL — `model.go` does not exist yet (undefined: Span, etc.).

- [ ] **Step 4: Write the implementation**

Create `model/model.go`:
```go
// Package model holds the provider-agnostic types that cross the S0 -> S1 seam.
// It contains data only (no logic beyond Span.End), so every other package can
// import it without creating import cycles.
package model

// Action is the enforcement decision S1 Core returns for a request.
type Action string

const (
	ActionAllow  Action = "allow"  // forward the body unchanged
	ActionWarn   Action = "warn"   // forward unchanged, but tell the developer
	ActionRedact Action = "redact" // forward a rewritten body with spans replaced
	ActionBlock  Action = "block"  // do not forward; return a synthesized error
)

// Source is which capture path produced the request.
type Source string

const (
	SourceProxy        Source = "proxy"
	SourceIDE          Source = "ide"
	SourceCLI          Source = "cli"
	SourceLocalGateway Source = "local_gateway"
)

// Target is which provider the request is bound for.
type Target string

const (
	TargetAnthropic Target = "anthropic"
	TargetOpenAI    Target = "openai"
	TargetUnknown   Target = "unknown"
)

// EndpointClass picks the latency tier for the request lifecycle.
type EndpointClass string

const (
	EndpointCompletion EndpointClass = "completion"
	EndpointChat       EndpointClass = "chat"
	EndpointDocument   EndpointClass = "document"
)

// Span is a byte range into a buffer (usually InterceptRequest.Body).
// It is zero-copy: it points at bytes we already hold, it does not copy them.
// In C++ terms it is like a {pointer_offset, length} view over the buffer.
type Span struct {
	Offset int
	Len    int
}

// End returns the exclusive end index, so Body[span.Offset:span.End()] is the run.
func (s Span) End() int { return s.Offset + s.Len }

// AttachmentKind records how an attachment's bytes are reached.
type AttachmentKind string

const (
	AttachInlineBase64 AttachmentKind = "inline_base64" // base64 sitting inside Body
	AttachPath         AttachmentKind = "path"          // a local file on disk
	AttachExternalURL  AttachmentKind = "external_url"  // a remote reference; S0 will not fetch it
	AttachUnknown      AttachmentKind = "unknown"       // attachment-shaped but unrecognized; never dropped
)

// AttachmentRef points at one attachment. Only the field(s) relevant to Kind are set.
type AttachmentRef struct {
	Name string
	MIME string
	Kind AttachmentKind
	Span Span   // inline_base64 / unknown-in-body: where the bytes live in Body
	Path string // path: local file path
	URL  string // external_url: remote reference
}

// InterceptRequest is the single structure S1 sees, regardless of provider.
type InterceptRequest struct {
	ID       string
	Source   Source
	Target   Target
	Endpoint EndpointClass
	Host     string
	Path     string

	Body        []byte          // body_ref: THE single buffer; spans/attachments index into it
	PromptSpans []Span          // byte range of each user/system text run
	Attachments []AttachmentRef // captured attachments (inline/path/url/unknown)
	Model       string          // params passthrough; also drives endpoint classification
}

// Redaction is one span to replace during REDACT. Empty Replacement => default marker.
type Redaction struct {
	Span        Span
	Replacement []byte
}

// FindingMeta is metadata about why a verdict was reached. It never carries raw matched content.
type FindingMeta struct {
	Category string
	Rule     string
}

// Verdict is S1's answer for one InterceptRequest.
type Verdict struct {
	Action     Action
	Redactions []Redaction
	Reason     string
	Findings   []FindingMeta
}
```

- [ ] **Step 5: Run test to verify it passes**

Run: `go test ./model/ -v`
Expected: PASS (`TestSpanEnd`, `TestEnumValues`).

- [ ] **Step 6: Commit**

```bash
git add go.mod model/model.go model/model_test.go
git commit -m "feat(model): provider-agnostic InterceptRequest/Verdict types"
```

---

### Task 2: `enforce` package — RewriteBody, BlockResponse, Notice

**Files:**
- Create: `enforce/enforce.go`
- Test: `enforce/enforce_test.go`

**Interfaces:**
- Consumes: `model` (Task 1).
- Produces:
  - `enforce.RewriteBody(w io.Writer, body []byte, redactions []model.Redaction) error` — streaming REDACT rewrite; validates bounds + non-overlap before writing anything.
  - `enforce.BlockResponse(target model.Target, reason string) (status int, jsonBody []byte)` — provider-native error, status 403.
  - `enforce.Notice(v model.Verdict) string` — developer-facing WARN/REDACT text; "" for ALLOW/BLOCK.

- [ ] **Step 1: Write the failing test**

Create `enforce/enforce_test.go`:
```go
package enforce

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/promptfence/s0/model"
)

// rewrite is a tiny helper: runs RewriteBody into a buffer and returns the bytes.
func rewrite(t *testing.T, body []byte, rs []model.Redaction) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := RewriteBody(&buf, body, rs); err != nil {
		t.Fatalf("RewriteBody returned error: %v", err)
	}
	return buf.Bytes()
}

func TestRewriteBody_NoRedactions_CopiesVerbatim(t *testing.T) {
	body := []byte(`{"a":"b"}`)
	if got := rewrite(t, body, nil); !bytes.Equal(got, body) {
		t.Fatalf("got %q, want %q", got, body)
	}
}

func TestRewriteBody_SingleSpan_DefaultMarker(t *testing.T) {
	body := []byte(`{"m":"SECRET"}`)
	// "SECRET" starts at index 7, length 6.
	rs := []model.Redaction{{Span: model.Span{Offset: 7, Len: 6}}}
	got := rewrite(t, body, rs)
	want := []byte(`{"m":"[REDACTED]"}`)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRewriteBody_SuppliedReplacement(t *testing.T) {
	body := []byte(`{"m":"SECRET"}`)
	rs := []model.Redaction{{Span: model.Span{Offset: 7, Len: 6}, Replacement: []byte("XX")}}
	if got := rewrite(t, body, rs); !bytes.Equal(got, []byte(`{"m":"XX"}`)) {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteBody_MultipleAdjacentAndEdges(t *testing.T) {
	// spans at the very start, adjacent, and at the very end.
	body := []byte("ABCDEFGH")
	rs := []model.Redaction{
		{Span: model.Span{Offset: 0, Len: 1}, Replacement: []byte("1")}, // A -> 1
		{Span: model.Span{Offset: 1, Len: 1}, Replacement: []byte("2")}, // B -> 2 (adjacent)
		{Span: model.Span{Offset: 7, Len: 1}, Replacement: []byte("9")}, // H -> 9 (end)
	}
	if got := rewrite(t, body, rs); !bytes.Equal(got, []byte("12CDEFG9")) {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteBody_UnsortedInputIsSorted(t *testing.T) {
	body := []byte("ABCDEFGH")
	rs := []model.Redaction{
		{Span: model.Span{Offset: 7, Len: 1}, Replacement: []byte("9")},
		{Span: model.Span{Offset: 0, Len: 1}, Replacement: []byte("1")},
	}
	if got := rewrite(t, body, rs); !bytes.Equal(got, []byte("1BCDEFG9")) {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteBody_ReplacementIsJSONEscaped(t *testing.T) {
	// A replacement containing a quote/backslash/newline must be escaped so the
	// rewritten body is still valid JSON.
	body := []byte(`{"m":"x"}`)
	rs := []model.Redaction{{Span: model.Span{Offset: 6, Len: 1}, Replacement: []byte("a\"b\\c\n")}}
	got := rewrite(t, body, rs)
	var v map[string]string
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatalf("rewritten body is not valid JSON: %v (%q)", err, got)
	}
	if v["m"] != "a\"b\\c\n" {
		t.Fatalf("decoded value = %q", v["m"])
	}
}

func TestRewriteBody_OutOfBounds(t *testing.T) {
	body := []byte("ABC")
	for _, r := range []model.Redaction{
		{Span: model.Span{Offset: -1, Len: 1}},
		{Span: model.Span{Offset: 0, Len: -1}},
		{Span: model.Span{Offset: 2, Len: 5}},
	} {
		if err := RewriteBody(&bytes.Buffer{}, body, []model.Redaction{r}); err == nil {
			t.Fatalf("expected out-of-bounds error for %v", r.Span)
		}
	}
}

func TestRewriteBody_Overlap(t *testing.T) {
	body := []byte("ABCDEF")
	rs := []model.Redaction{
		{Span: model.Span{Offset: 0, Len: 3}},
		{Span: model.Span{Offset: 2, Len: 2}},
	}
	if err := RewriteBody(&bytes.Buffer{}, body, rs); err == nil {
		t.Fatalf("expected overlap error")
	}
}

func TestBlockResponse_Shapes(t *testing.T) {
	tests := []struct {
		target model.Target
		check  func(t *testing.T, body []byte)
	}{
		{model.TargetAnthropic, func(t *testing.T, b []byte) {
			var v struct {
				Type  string `json:"type"`
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			if v.Type != "error" || v.Error.Message != "nope \"quote\"" {
				t.Fatalf("anthropic shape wrong: %q", b)
			}
		}},
		{model.TargetOpenAI, func(t *testing.T, b []byte) {
			var v struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			if v.Error.Message != "nope \"quote\"" {
				t.Fatalf("openai shape wrong: %q", b)
			}
		}},
		{model.TargetUnknown, func(t *testing.T, b []byte) {
			var v struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			if v.Error.Message != "nope \"quote\"" {
				t.Fatalf("unknown shape wrong: %q", b)
			}
		}},
	}
	for _, tt := range tests {
		status, body := BlockResponse(tt.target, `nope "quote"`)
		if status != 403 {
			t.Fatalf("status = %d, want 403", status)
		}
		tt.check(t, body)
	}
}

func TestNotice(t *testing.T) {
	if got := Notice(model.Verdict{Action: model.ActionAllow}); got != "" {
		t.Fatalf("allow notice = %q, want empty", got)
	}
	if got := Notice(model.Verdict{Action: model.ActionBlock}); got != "" {
		t.Fatalf("block notice = %q, want empty", got)
	}
	if got := Notice(model.Verdict{Action: model.ActionWarn, Reason: "PII"}); got == "" {
		t.Fatalf("warn notice should be non-empty")
	}
	if got := Notice(model.Verdict{Action: model.ActionRedact}); got == "" {
		t.Fatalf("redact notice should be non-empty")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./enforce/`
Expected: FAIL — `enforce.go` not written (undefined: RewriteBody, etc.).

- [ ] **Step 3: Write the implementation**

Create `enforce/enforce.go`:
```go
// Package enforce turns a Verdict into wire bytes. It is pure: it produces bytes,
// it does not touch sockets. The transport layer (a later slice) does the I/O.
package enforce

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/promptfence/s0/model"
)

// defaultMarker replaces a redacted span when the Verdict supplies no Replacement.
// It is JSON-string-safe on its own (no quotes/backslashes/control chars).
var defaultMarker = []byte("[REDACTED]")

// RewriteBody streams body to w, substituting replacement bytes at each redaction
// span. Peak memory is O(buffer), not O(body): we never build a second full body.
//
// Redactions may arrive unsorted; they must be in-bounds and non-overlapping.
// We validate everything BEFORE writing so a bad verdict never emits a
// half-rewritten (invalid) payload onto the wire.
func RewriteBody(w io.Writer, body []byte, redactions []model.Redaction) error {
	// Copy the slice before sorting so we do not mutate the caller's data.
	rs := make([]model.Redaction, len(redactions))
	copy(rs, redactions)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Span.Offset < rs[j].Span.Offset })

	// Validate: in-bounds and non-overlapping (adjacent is allowed).
	prevEnd := 0
	for _, r := range rs {
		if r.Span.Offset < 0 || r.Span.Len < 0 || r.Span.End() > len(body) {
			return fmt.Errorf("enforce: redaction span %+v out of bounds (body len %d)", r.Span, len(body))
		}
		if r.Span.Offset < prevEnd {
			return fmt.Errorf("enforce: overlapping redaction span %+v", r.Span)
		}
		prevEnd = r.Span.End()
	}

	// Single forward pass: copy the gaps, emit the (escaped) replacement at each span.
	cursor := 0
	for _, r := range rs {
		if _, err := w.Write(body[cursor:r.Span.Offset]); err != nil {
			return err
		}
		repl := r.Replacement
		if len(repl) == 0 {
			repl = defaultMarker
		}
		if _, err := w.Write(jsonEscape(repl)); err != nil {
			return err
		}
		cursor = r.Span.End()
	}
	// The tail after the last span.
	_, err := w.Write(body[cursor:])
	return err
}

// jsonEscape returns b with the characters that are illegal inside a JSON string
// escaped (", \, and control chars < 0x20). Since redaction spans always fall
// inside a JSON string value, this keeps the rewritten body valid. It allocates
// only when something actually needs escaping.
func jsonEscape(b []byte) []byte {
	need := false
	for _, c := range b {
		if c == '"' || c == '\\' || c < 0x20 {
			need = true
			break
		}
	}
	if !need {
		return b
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(b)+8)
	for _, c := range b {
		switch {
		case c == '"':
			out = append(out, '\\', '"')
		case c == '\\':
			out = append(out, '\\', '\\')
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		default:
			out = append(out, c)
		}
	}
	return out
}

// BlockResponse returns an HTTP status and a provider-native JSON error body for a
// BLOCK verdict. Status is 403 (policy refusal). Built with encoding/json because
// BLOCK is rare and off the hot path, so correctness beats micro-optimization.
func BlockResponse(target model.Target, reason string) (int, []byte) {
	const status = 403
	var payload any
	switch target {
	case model.TargetAnthropic:
		payload = map[string]any{
			"type":  "error",
			"error": map[string]any{"type": "permission_error", "message": reason},
		}
	case model.TargetOpenAI:
		payload = map[string]any{
			"error": map[string]any{"message": reason, "type": "permission_error", "code": nil},
		}
	default:
		payload = map[string]any{"error": map[string]any{"message": reason}}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		// Practically impossible for these shapes, but never emit invalid JSON.
		body = []byte(`{"error":{"message":"blocked by PromptFence policy"}}`)
	}
	return status, body
}

// Notice returns the developer-facing text for WARN/REDACT. Empty for ALLOW/BLOCK
// (ALLOW says nothing; BLOCK's message travels in BlockResponse instead).
func Notice(v model.Verdict) string {
	switch v.Action {
	case model.ActionWarn:
		if v.Reason != "" {
			return "PromptFence warning: " + v.Reason
		}
		return "PromptFence warning: this request may contain sensitive data."
	case model.ActionRedact:
		if v.Reason != "" {
			return "PromptFence redacted sensitive data: " + v.Reason
		}
		return "PromptFence redacted sensitive data before sending."
	default:
		return ""
	}
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./enforce/ -v`
Expected: PASS (all enforce tests).

- [ ] **Step 5: Commit**

```bash
git add enforce/enforce.go enforce/enforce_test.go
git commit -m "feat(enforce): streaming REDACT rewrite, BLOCK response, WARN notice"
```

---

### Task 3: `normalize` package — offset helper, target/endpoint detection, dispatch

**Files:**
- Create: `normalize/normalize.go`
- Test: `normalize/normalize_test.go`

**Interfaces:**
- Consumes: `model` (Task 1), `github.com/buger/jsonparser`.
- Produces:
  - `normalize.Normalize(id string, src model.Source, target model.Target, host, path string, body []byte) (model.InterceptRequest, error)` — auto-detects target from host when `target == model.TargetUnknown`; dispatches to the provider parser; returns an error for malformed/unparseable known-provider bodies.
  - Internal (used by Tasks 4 & 5): `subsliceOffset(parent, sub []byte) int`, `detectTarget(host string) model.Target`, `classifyEndpoint(target model.Target, path string) model.EndpointClass`, and a `spanCollector` with `addText(val []byte)` / `addAttachment(ref model.AttachmentRef)`.

- [ ] **Step 1: Add the jsonparser dependency**

Run:
```bash
cd /home/ns-pbasopia/Project/PromptFence
go get github.com/buger/jsonparser@latest
```
Expected: `go.mod` gains `require github.com/buger/jsonparser vX.Y.Z` and `go.sum` is created. (If the environment is offline, vendor the module instead: `go mod vendor` after obtaining it; note this in the commit.)

- [ ] **Step 2: Write the failing test**

Create `normalize/normalize_test.go`:
```go
package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

func TestSubsliceOffset(t *testing.T) {
	parent := []byte("HELLOWORLD")
	sub := parent[5:] // "WORLD" — shares parent's backing array
	if got := subsliceOffset(parent, sub); got != 5 {
		t.Fatalf("subsliceOffset = %d, want 5", got)
	}
	if got := subsliceOffset(parent, parent[0:0]); got != 0 {
		t.Fatalf("empty sub offset = %d, want 0", got)
	}
}

func TestDetectTarget(t *testing.T) {
	tests := map[string]model.Target{
		"api.anthropic.com": model.TargetAnthropic,
		"api.openai.com":    model.TargetOpenAI,
		"example.com":       model.TargetUnknown,
		"":                  model.TargetUnknown,
	}
	for host, want := range tests {
		if got := detectTarget(host); got != want {
			t.Fatalf("detectTarget(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestClassifyEndpoint(t *testing.T) {
	if got := classifyEndpoint(model.TargetOpenAI, "/v1/completions"); got != model.EndpointCompletion {
		t.Fatalf("legacy completions = %q, want completion", got)
	}
	if got := classifyEndpoint(model.TargetOpenAI, "/v1/chat/completions"); got != model.EndpointChat {
		t.Fatalf("chat completions = %q, want chat", got)
	}
	if got := classifyEndpoint(model.TargetAnthropic, "/v1/messages"); got != model.EndpointChat {
		t.Fatalf("messages = %q, want chat", got)
	}
}

func TestNormalize_UnknownTargetIsOpaque(t *testing.T) {
	// Unknown host => no parser runs, no spans, no error (S1/policy decides).
	ir, err := Normalize("id1", model.SourceProxy, model.TargetUnknown, "example.com", "/x", []byte(`{"anything":1}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ir.Target != model.TargetUnknown || len(ir.PromptSpans) != 0 {
		t.Fatalf("expected opaque unknown, got %+v", ir)
	}
	if ir.ID != "id1" || ir.Source != model.SourceProxy || ir.Host != "example.com" {
		t.Fatalf("metadata not carried through: %+v", ir)
	}
}

func TestNormalize_MalformedKnownBodyErrors(t *testing.T) {
	_, err := Normalize("id2", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(`{not json`))
	if err == nil {
		t.Fatalf("expected error for malformed OpenAI body")
	}
}

func TestNormalize_ExplicitTargetOverridesHost(t *testing.T) {
	// Local gateway forces the OpenAI parser even on a localhost host.
	ir, err := Normalize("id3", model.SourceLocalGateway, model.TargetOpenAI, "127.0.0.1:1234", "/v1/chat/completions",
		[]byte(`{"model":"local","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ir.Target != model.TargetOpenAI || len(ir.PromptSpans) != 1 {
		t.Fatalf("explicit target/parse failed: %+v", ir)
	}
}
```

- [ ] **Step 3: Run test to verify it fails**

Run: `go test ./normalize/`
Expected: FAIL — `normalize.go` not written.

- [ ] **Step 4: Write the implementation**

Create `normalize/normalize.go`:
```go
// Package normalize parses a captured request body into a provider-agnostic
// model.InterceptRequest. It records byte SPANS into the original body rather than
// copying text out, which keeps the happy path allocation-free.
package normalize

import (
	"strings"
	"unsafe"

	"github.com/buger/jsonparser"
	"github.com/promptfence/s0/model"
)

// subsliceOffset returns the start index of sub within parent.
//
// jsonparser returns each value as a slice that SHARES parent's backing array
// (this aliasing is how it avoids allocating). So the distance between the two
// slice start pointers is exactly the byte offset — the Go equivalent of the C++
// pointer subtraction (sub.data - parent.data). We only read the pointers here;
// Go's GC does not move heap-allocated slices, so the value is stable.
func subsliceOffset(parent, sub []byte) int {
	if len(sub) == 0 {
		return 0 // empty value: offset is unused (we never record zero-length spans)
	}
	return int(uintptr(unsafe.Pointer(&sub[0])) - uintptr(unsafe.Pointer(&parent[0])))
}

// detectTarget maps a host to a known provider. The allowlist is data-driven so
// new targets are a map entry, not code changes (parent design §3.4).
func detectTarget(host string) model.Target {
	switch host {
	case "api.anthropic.com":
		return model.TargetAnthropic
	case "api.openai.com":
		return model.TargetOpenAI
	default:
		return model.TargetUnknown
	}
}

// classifyEndpoint picks the latency tier. Simple explicit rule for this slice;
// real per-target mapping is a later open item.
func classifyEndpoint(_ model.Target, path string) model.EndpointClass {
	// Legacy text completion endpoint fires per keystroke -> completion tier.
	// The chat endpoint contains "/chat/", so check that first.
	if strings.Contains(path, "/chat/") {
		return model.EndpointChat
	}
	if strings.HasSuffix(path, "/completions") {
		return model.EndpointCompletion
	}
	return model.EndpointChat
}

// spanCollector accumulates spans/attachments into an InterceptRequest while a
// parser walks the body. It centralizes the offset math so the parsers stay simple.
type spanCollector struct {
	ir *model.InterceptRequest
}

// addText records a text run. val must be a sub-slice of ir.Body (as jsonparser
// returns). Empty runs are skipped — they carry no data to inspect or redact.
func (c *spanCollector) addText(val []byte) {
	if len(val) == 0 {
		return
	}
	c.ir.PromptSpans = append(c.ir.PromptSpans, model.Span{
		Offset: subsliceOffset(c.ir.Body, val),
		Len:    len(val),
	})
}

// addAttachment records one attachment ref (already fully built by the parser).
func (c *spanCollector) addAttachment(ref model.AttachmentRef) {
	c.ir.Attachments = append(c.ir.Attachments, ref)
}

// spanOf builds a Span for a sub-slice of ir.Body.
func (c *spanCollector) spanOf(val []byte) model.Span {
	return model.Span{Offset: subsliceOffset(c.ir.Body, val), Len: len(val)}
}

// Normalize parses body into an InterceptRequest. If target is TargetUnknown it is
// auto-detected from host. Malformed known-provider bodies return an error so the
// caller can fail closed; an unknown target is returned opaque (no spans, no error).
func Normalize(id string, src model.Source, target model.Target, host, path string, body []byte) (model.InterceptRequest, error) {
	if target == model.TargetUnknown {
		target = detectTarget(host)
	}
	ir := model.InterceptRequest{
		ID:       id,
		Source:   src,
		Target:   target,
		Endpoint: classifyEndpoint(target, path),
		Host:     host,
		Path:     path,
		Body:     body,
	}
	c := &spanCollector{ir: &ir}

	switch target {
	case model.TargetAnthropic:
		if err := parseAnthropic(c); err != nil {
			return model.InterceptRequest{}, err
		}
	case model.TargetOpenAI:
		if err := parseOpenAI(c); err != nil {
			return model.InterceptRequest{}, err
		}
	default:
		// Unknown target: leave opaque. S1/policy decides what to do.
	}
	// Model is best-effort metadata; a missing "model" key is not an error.
	if m, err := jsonparser.GetString(body, "model"); err == nil {
		ir.Model = m
	}
	return ir, nil
}
```

Note: `parseAnthropic` and `parseOpenAI` are added in Tasks 5 and 4. To keep this task compiling and testable on its own, add temporary stubs at the bottom of `normalize.go` now; each later task replaces its stub:
```go
// --- temporary stubs, replaced in later tasks ---
func parseAnthropic(c *spanCollector) error { return nil } // replaced in Task 5
func parseOpenAI(c *spanCollector) error    { return nil } // replaced in Task 4
```
The `TestNormalize_ExplicitTargetOverridesHost` test asserts 1 span, so it will FAIL until Task 4 replaces the OpenAI stub. Mark that one test `t.Skip("implemented in Task 4")` for now, and remove the skip in Task 4.

- [ ] **Step 5: Run test to verify it passes**

Run: `go test ./normalize/ -v`
Expected: PASS for `TestSubsliceOffset`, `TestDetectTarget`, `TestClassifyEndpoint`, `TestNormalize_UnknownTargetIsOpaque`, `TestNormalize_MalformedKnownBodyErrors`; `TestNormalize_ExplicitTargetOverridesHost` SKIPPED.

Note: `TestNormalize_MalformedKnownBodyErrors` relies on the OpenAI parser rejecting bad JSON, which the stub does not. Also `t.Skip` that test with `// un-skip in Task 4` and un-skip in Task 4.

- [ ] **Step 6: Commit**

```bash
git add go.mod go.sum normalize/normalize.go normalize/normalize_test.go
git commit -m "feat(normalize): offset helper, target detection, endpoint class, dispatch"
```

---

### Task 4: `normalize` — OpenAI parser

**Files:**
- Modify: `normalize/normalize.go` (replace the `parseOpenAI` stub)
- Create: `normalize/openai.go`
- Test: `normalize/openai_test.go`

**Interfaces:**
- Consumes: `spanCollector` (Task 3), `jsonparser`, `model`.
- Produces: `parseOpenAI(c *spanCollector) error` — fills `PromptSpans` (string content + `text` parts) and `Attachments` (`image_url`: `data:` base64 → inline; `http(s)` → external_url; `file://` → path; unrecognized → unknown).

- [ ] **Step 1: Remove the OpenAI stub and un-skip tests**

In `normalize/normalize.go` delete the line `func parseOpenAI(c *spanCollector) error    { return nil } // replaced in Task 4`. In `normalize/normalize_test.go` remove the two `t.Skip(...)` lines added in Task 3.

- [ ] **Step 2: Write the failing test**

Create `normalize/openai_test.go`:
```go
package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

// spanText returns the body bytes a span points at — the proof that offsets are right.
func spanText(ir model.InterceptRequest, s model.Span) string {
	return string(ir.Body[s.Offset:s.End()])
}

func normOpenAI(t *testing.T, body string) model.InterceptRequest {
	t.Helper()
	ir, err := Normalize("id", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", []byte(body))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	return ir
}

func TestOpenAI_StringContent(t *testing.T) {
	ir := normOpenAI(t, `{"model":"gpt-4o","messages":[{"role":"user","content":"hello world"}]}`)
	if len(ir.PromptSpans) != 1 || spanText(ir, ir.PromptSpans[0]) != "hello world" {
		t.Fatalf("spans = %+v", ir.PromptSpans)
	}
	if ir.Model != "gpt-4o" {
		t.Fatalf("model = %q", ir.Model)
	}
}

func TestOpenAI_MultiMessageAndTextParts(t *testing.T) {
	body := `{"messages":[
		{"role":"system","content":"be brief"},
		{"role":"user","content":[{"type":"text","text":"look here"}]}
	]}`
	ir := normOpenAI(t, body)
	if len(ir.PromptSpans) != 2 {
		t.Fatalf("want 2 spans, got %+v", ir.PromptSpans)
	}
	if spanText(ir, ir.PromptSpans[0]) != "be brief" || spanText(ir, ir.PromptSpans[1]) != "look here" {
		t.Fatalf("span text wrong: %q, %q", spanText(ir, ir.PromptSpans[0]), spanText(ir, ir.PromptSpans[1]))
	}
}

func TestOpenAI_InlineBase64Image(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 {
		t.Fatalf("want 1 attachment, got %+v", ir.Attachments)
	}
	a := ir.Attachments[0]
	if a.Kind != model.AttachInlineBase64 || a.MIME != "image/png" {
		t.Fatalf("attachment meta wrong: %+v", a)
	}
	if got := string(ir.Body[a.Span.Offset:a.Span.End()]); got != "aGVsbG8=" {
		t.Fatalf("attachment span bytes = %q", got)
	}
}

func TestOpenAI_ExternalAndFileURLs(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image_url","image_url":{"url":"https://ex.com/a.png"}},
		{"type":"image_url","image_url":{"url":"file:///tmp/b.png"}}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 2 {
		t.Fatalf("want 2, got %+v", ir.Attachments)
	}
	if ir.Attachments[0].Kind != model.AttachExternalURL || ir.Attachments[0].URL != "https://ex.com/a.png" {
		t.Fatalf("external url wrong: %+v", ir.Attachments[0])
	}
	if ir.Attachments[1].Kind != model.AttachPath || ir.Attachments[1].Path != "/tmp/b.png" {
		t.Fatalf("file path wrong: %+v", ir.Attachments[1])
	}
}

func TestOpenAI_UnrecognizedImageURLIsUnknown(t *testing.T) {
	// A data: URI that is not base64 is attachment-shaped but unrecognized -> unknown, not dropped.
	body := `{"messages":[{"role":"user","content":[
		{"type":"image_url","image_url":{"url":"data:image/png,rawnotbase64"}}
	]}]}`
	ir := normOpenAI(t, body)
	if len(ir.Attachments) != 1 || ir.Attachments[0].Kind != model.AttachUnknown {
		t.Fatalf("want 1 unknown attachment, got %+v", ir.Attachments)
	}
}
```

- [ ] **Step 3: Run test to verify it fails**

Run: `go test ./normalize/`
Expected: FAIL — `parseOpenAI` undefined (stub removed) / `openai.go` not written.

- [ ] **Step 4: Write the implementation**

Create `normalize/openai.go`:
```go
package normalize

import (
	"bytes"

	"github.com/buger/jsonparser"
	"github.com/promptfence/s0/model"
)

// parseOpenAI walks an OpenAI chat/completions body. Shape:
//
//	{"model":"...","messages":[
//	   {"role":"user","content":"text"} | {"role":"user","content":[ parts... ]}
//	]}
//
// A "part" is {"type":"text","text":"..."} or {"type":"image_url","image_url":{"url":"..."}}.
func parseOpenAI(c *spanCollector) error {
	body := c.ir.Body
	// If "messages" is missing or the body is not valid JSON, that's a parse failure.
	if _, dt, _, err := jsonparser.Get(body, "messages"); err != nil || dt != jsonparser.Array {
		return errBadBody("openai", "missing messages array")
	}
	var walkErr error
	_, _ = jsonparser.ArrayEach(body, func(msg []byte, dt jsonparser.ValueType, _ int, _ error) {
		if walkErr != nil || dt != jsonparser.Object {
			return
		}
		content, cdt, _, err := jsonparser.Get(msg, "content")
		if err != nil {
			return // message without content; skip
		}
		switch cdt {
		case jsonparser.String:
			c.addText(content) // raw inner bytes, aliased to body
		case jsonparser.Array:
			_, _ = jsonparser.ArrayEach(content, func(part []byte, pdt jsonparser.ValueType, _ int, _ error) {
				if pdt != jsonparser.Object {
					return
				}
				openAIPart(c, part)
			})
		}
	}, "messages")
	return walkErr
}

// openAIPart handles one content part.
func openAIPart(c *spanCollector, part []byte) {
	typ, _ := jsonparser.GetString(part, "type")
	switch typ {
	case "text":
		if val, dt, _, err := jsonparser.Get(part, "text"); err == nil && dt == jsonparser.String {
			c.addText(val)
		}
	case "image_url":
		// Get the raw url value (aliased to body) so we can span the base64 payload.
		urlVal, dt, _, err := jsonparser.Get(part, "image_url", "url")
		if err != nil || dt != jsonparser.String {
			return
		}
		c.addAttachment(classifyURL(c, urlVal))
	}
}

// classifyURL turns a url value into an AttachmentRef. urlVal is aliased to Body.
func classifyURL(c *spanCollector, urlVal []byte) model.AttachmentRef {
	const dataPrefix = "data:"
	const b64Sep = ";base64,"
	switch {
	case bytes.HasPrefix(urlVal, []byte(dataPrefix)):
		// data:<mime>;base64,<payload>
		sep := bytes.Index(urlVal, []byte(b64Sep))
		if sep < 0 {
			// data: URI but not base64 -> attachment-shaped but unrecognized.
			return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(urlVal)}
		}
		mime := string(urlVal[len(dataPrefix):sep])
		payload := urlVal[sep+len(b64Sep):]
		return model.AttachmentRef{Kind: model.AttachInlineBase64, MIME: mime, Span: c.spanOf(payload)}
	case bytes.HasPrefix(urlVal, []byte("file://")):
		return model.AttachmentRef{Kind: model.AttachPath, Path: string(urlVal[len("file://"):])}
	case bytes.HasPrefix(urlVal, []byte("http://")), bytes.HasPrefix(urlVal, []byte("https://")):
		return model.AttachmentRef{Kind: model.AttachExternalURL, URL: string(urlVal)}
	default:
		return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(urlVal)}
	}
}
```

Add the shared error helper to `normalize.go` (used by both parsers):
```go
import "fmt" // add to the import block in normalize.go

// errBadBody is the single error type parsers return for unparseable input.
func errBadBody(provider, why string) error {
	return fmt.Errorf("normalize: %s: %s", provider, why)
}
```

- [ ] **Step 5: Run test to verify it passes**

Run: `go test ./normalize/ -v`
Expected: PASS for all OpenAI tests plus the previously-skipped `TestNormalize_ExplicitTargetOverridesHost` and `TestNormalize_MalformedKnownBodyErrors`.

- [ ] **Step 6: Commit**

```bash
git add normalize/openai.go normalize/openai_test.go normalize/normalize.go normalize/normalize_test.go
git commit -m "feat(normalize): OpenAI chat/completions parser with attachments"
```

---

### Task 5: `normalize` — Anthropic parser

**Files:**
- Modify: `normalize/normalize.go` (replace the `parseAnthropic` stub)
- Create: `normalize/anthropic.go`
- Test: `normalize/anthropic_test.go`

**Interfaces:**
- Consumes: `spanCollector` (Task 3), `classifyURL` (Task 4), `jsonparser`, `model`.
- Produces: `parseAnthropic(c *spanCollector) error` — fills `PromptSpans` (top-level `system` string or `text` blocks; each message's string content or `text` blocks) and `Attachments` (`image`/`document` blocks: `source.type=base64` → inline; `source.type=url` → file/external via `classifyURL`; unrecognized source → unknown).

- [ ] **Step 1: Remove the Anthropic stub**

In `normalize/normalize.go` delete `func parseAnthropic(c *spanCollector) error { return nil } // replaced in Task 5`.

- [ ] **Step 2: Write the failing test**

Create `normalize/anthropic_test.go`:
```go
package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

func normAnthropic(t *testing.T, body string) model.InterceptRequest {
	t.Helper()
	ir, err := Normalize("id", model.SourceProxy, model.TargetAnthropic, "api.anthropic.com", "/v1/messages", []byte(body))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	return ir
}

func TestAnthropic_SystemStringAndStringContent(t *testing.T) {
	body := `{"model":"claude","system":"be nice","messages":[{"role":"user","content":"hi there"}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 2 {
		t.Fatalf("want 2 spans, got %+v", ir.PromptSpans)
	}
	if spanText(ir, ir.PromptSpans[0]) != "be nice" || spanText(ir, ir.PromptSpans[1]) != "hi there" {
		t.Fatalf("span text wrong")
	}
	if ir.Model != "claude" {
		t.Fatalf("model = %q", ir.Model)
	}
}

func TestAnthropic_SystemBlocksAndContentBlocks(t *testing.T) {
	body := `{"system":[{"type":"text","text":"sys one"}],
		"messages":[{"role":"user","content":[{"type":"text","text":"msg one"}]}]}`
	ir := normAnthropic(t, body)
	if len(ir.PromptSpans) != 2 ||
		spanText(ir, ir.PromptSpans[0]) != "sys one" ||
		spanText(ir, ir.PromptSpans[1]) != "msg one" {
		t.Fatalf("spans wrong: %+v", ir.PromptSpans)
	}
}

func TestAnthropic_InlineBase64Image(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"YWJj"}}
	]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 1 {
		t.Fatalf("want 1 attachment, got %+v", ir.Attachments)
	}
	a := ir.Attachments[0]
	if a.Kind != model.AttachInlineBase64 || a.MIME != "image/jpeg" ||
		string(ir.Body[a.Span.Offset:a.Span.End()]) != "YWJj" {
		t.Fatalf("attachment wrong: %+v", a)
	}
}

func TestAnthropic_URLSourceAndUnknownSource(t *testing.T) {
	body := `{"messages":[{"role":"user","content":[
		{"type":"image","source":{"type":"url","url":"https://ex.com/a.png"}},
		{"type":"document","source":{"type":"weird"}}
	]}]}`
	ir := normAnthropic(t, body)
	if len(ir.Attachments) != 2 {
		t.Fatalf("want 2, got %+v", ir.Attachments)
	}
	if ir.Attachments[0].Kind != model.AttachExternalURL {
		t.Fatalf("want external url, got %+v", ir.Attachments[0])
	}
	if ir.Attachments[1].Kind != model.AttachUnknown {
		t.Fatalf("want unknown, got %+v", ir.Attachments[1])
	}
}
```

- [ ] **Step 3: Run test to verify it fails**

Run: `go test ./normalize/`
Expected: FAIL — `parseAnthropic` undefined / `anthropic.go` not written.

- [ ] **Step 4: Write the implementation**

Create `normalize/anthropic.go`:
```go
package normalize

import (
	"github.com/buger/jsonparser"
	"github.com/promptfence/s0/model"
)

// parseAnthropic walks an Anthropic Messages body. Shape:
//
//	{"model":"...","system": "text" | [ {"type":"text","text":"..."} ],
//	 "messages":[ {"role":"user","content": "text" | [ blocks... ]} ]}
//
// A block is {"type":"text","text":"..."} or
// {"type":"image"|"document","source":{"type":"base64","media_type","data"} | {"type":"url","url"}}.
func parseAnthropic(c *spanCollector) error {
	body := c.ir.Body
	// "system" is optional; when present it is a string or an array of text blocks.
	if sys, dt, _, err := jsonparser.Get(body, "system"); err == nil {
		switch dt {
		case jsonparser.String:
			c.addText(sys)
		case jsonparser.Array:
			_, _ = jsonparser.ArrayEach(sys, func(block []byte, bdt jsonparser.ValueType, _ int, _ error) {
				if bdt == jsonparser.Object {
					anthropicTextBlock(c, block)
				}
			})
		}
	}
	// "messages" is required.
	if _, dt, _, err := jsonparser.Get(body, "messages"); err != nil || dt != jsonparser.Array {
		return errBadBody("anthropic", "missing messages array")
	}
	_, _ = jsonparser.ArrayEach(body, func(msg []byte, dt jsonparser.ValueType, _ int, _ error) {
		if dt != jsonparser.Object {
			return
		}
		content, cdt, _, err := jsonparser.Get(msg, "content")
		if err != nil {
			return
		}
		switch cdt {
		case jsonparser.String:
			c.addText(content)
		case jsonparser.Array:
			_, _ = jsonparser.ArrayEach(content, func(block []byte, bdt jsonparser.ValueType, _ int, _ error) {
				if bdt == jsonparser.Object {
					anthropicBlock(c, block)
				}
			})
		}
	}, "messages")
	return nil
}

// anthropicTextBlock records a {"type":"text","text":...} block's text.
func anthropicTextBlock(c *spanCollector, block []byte) {
	if typ, _ := jsonparser.GetString(block, "type"); typ != "text" {
		return
	}
	if val, dt, _, err := jsonparser.Get(block, "text"); err == nil && dt == jsonparser.String {
		c.addText(val)
	}
}

// anthropicBlock handles a message content block (text OR image/document attachment).
func anthropicBlock(c *spanCollector, block []byte) {
	typ, _ := jsonparser.GetString(block, "type")
	switch typ {
	case "text":
		anthropicTextBlock(c, block)
	case "image", "document":
		c.addAttachment(anthropicAttachment(c, block))
	}
}

// anthropicAttachment classifies an image/document block's source.
func anthropicAttachment(c *spanCollector, block []byte) model.AttachmentRef {
	srcType, _ := jsonparser.GetString(block, "source", "type")
	switch srcType {
	case "base64":
		mime, _ := jsonparser.GetString(block, "source", "media_type")
		data, dt, _, err := jsonparser.Get(block, "source", "data")
		if err != nil || dt != jsonparser.String {
			return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(block)}
		}
		return model.AttachmentRef{Kind: model.AttachInlineBase64, MIME: mime, Span: c.spanOf(data)}
	case "url":
		urlVal, dt, _, err := jsonparser.Get(block, "source", "url")
		if err != nil || dt != jsonparser.String {
			return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(block)}
		}
		return classifyURL(c, urlVal) // reuse OpenAI's file/http/data logic (Task 4)
	default:
		// attachment-shaped but unrecognized source -> never dropped.
		return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(block)}
	}
}
```

- [ ] **Step 5: Run test to verify it passes**

Run: `go test ./normalize/ -v`
Expected: PASS (all Anthropic + OpenAI + dispatch tests).

- [ ] **Step 6: Commit**

```bash
git add normalize/anthropic.go normalize/anthropic_test.go normalize/normalize.go
git commit -m "feat(normalize): Anthropic Messages parser with attachments"
```

---

### Task 6: `attach` package — stream attachment bytes

**Files:**
- Create: `attach/attach.go`
- Test: `attach/attach_test.go`

**Interfaces:**
- Consumes: `model` (Task 1).
- Produces:
  - `attach.Open(ref model.AttachmentRef, body []byte) (io.ReadCloser, error)` — inline base64 → streaming decoder; path → open file; external_url → `ErrUnresolved`; unknown-in-body → raw span bytes.
  - `attach.ErrUnresolved` (sentinel error for external URLs S0 will not fetch).

- [ ] **Step 1: Write the failing test**

Create `attach/attach_test.go`:
```go
package attach

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/promptfence/s0/model"
)

func readAll(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	return b
}

func TestOpen_InlineBase64(t *testing.T) {
	body := []byte(`{"d":"aGVsbG8="}`) // base64 of "hello" starts at index 6, len 8
	ref := model.AttachmentRef{Kind: model.AttachInlineBase64, Span: model.Span{Offset: 6, Len: 8}}
	rc, err := Open(ref, body)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}
	if got := readAll(t, rc); string(got) != "hello" {
		t.Fatalf("decoded = %q, want hello", got)
	}
}

func TestOpen_InlineBase64_Bad(t *testing.T) {
	body := []byte("!!!!") // not valid base64
	ref := model.AttachmentRef{Kind: model.AttachInlineBase64, Span: model.Span{Offset: 0, Len: 4}}
	rc, err := Open(ref, body)
	if err != nil {
		t.Fatalf("Open should defer decode; got %v", err)
	}
	if _, err := io.ReadAll(rc); err == nil {
		t.Fatalf("expected decode error on read")
	}
	rc.Close()
}

func TestOpen_Path(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(p, []byte("file bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, err := Open(model.AttachmentRef{Kind: model.AttachPath, Path: p}, nil)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}
	if got := readAll(t, rc); string(got) != "file bytes" {
		t.Fatalf("got %q", got)
	}
}

func TestOpen_Path_Missing(t *testing.T) {
	_, err := Open(model.AttachmentRef{Kind: model.AttachPath, Path: "/no/such/file"}, nil)
	if err == nil {
		t.Fatalf("expected error opening missing file")
	}
}

func TestOpen_ExternalURL_Unresolved(t *testing.T) {
	_, err := Open(model.AttachmentRef{Kind: model.AttachExternalURL, URL: "https://ex.com/a"}, nil)
	if !errors.Is(err, ErrUnresolved) {
		t.Fatalf("want ErrUnresolved, got %v", err)
	}
}

func TestOpen_UnknownInBody(t *testing.T) {
	body := []byte("0123456789")
	ref := model.AttachmentRef{Kind: model.AttachUnknown, Span: model.Span{Offset: 2, Len: 3}}
	rc, err := Open(ref, body)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}
	if got := readAll(t, rc); string(got) != "234" {
		t.Fatalf("got %q", got)
	}
}

func TestOpen_BadSpan(t *testing.T) {
	_, err := Open(model.AttachmentRef{Kind: model.AttachInlineBase64, Span: model.Span{Offset: 5, Len: 100}}, []byte("abc"))
	if err == nil {
		t.Fatalf("expected out-of-bounds span error")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./attach/`
Expected: FAIL — `attach.go` not written.

- [ ] **Step 3: Write the implementation**

Create `attach/attach.go`:
```go
// Package attach streams an attachment's RAW bytes for S1 to inspect. It reads on
// demand — inline base64 is decoded through a fixed-size decoder, path refs are
// read straight off disk — so memory stays O(buffer), never O(attachment).
package attach

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/promptfence/s0/model"
)

// ErrUnresolved is returned for attachments S0 cannot (and must not) fetch itself,
// e.g. a remote https URL — fetching it would itself be egress.
var ErrUnresolved = errors.New("attach: attachment is not locally resolvable")

// Open returns a stream of the attachment's raw bytes. The caller MUST Close it.
func Open(ref model.AttachmentRef, body []byte) (io.ReadCloser, error) {
	switch ref.Kind {
	case model.AttachInlineBase64:
		src, err := spanReader(body, ref.Span)
		if err != nil {
			return nil, err
		}
		// base64.NewDecoder reads and decodes lazily in chunks, so the encoded and
		// decoded forms are never both fully resident (parent design §5).
		dec := base64.NewDecoder(base64.StdEncoding, src)
		return io.NopCloser(dec), nil

	case model.AttachUnknown:
		// Unknown but present in the body: hand back the raw span bytes as-is.
		src, err := spanReader(body, ref.Span)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(src), nil

	case model.AttachPath:
		// Read directly from the path. os.Open streams; it does not slurp.
		return os.Open(ref.Path)

	case model.AttachExternalURL:
		return nil, fmt.Errorf("%w: %s", ErrUnresolved, ref.URL)

	default:
		return nil, fmt.Errorf("attach: unsupported attachment kind %q", ref.Kind)
	}
}

// spanReader returns a reader over body[span], validating bounds first.
func spanReader(body []byte, span model.Span) (io.Reader, error) {
	if span.Offset < 0 || span.Len < 0 || span.End() > len(body) {
		return nil, fmt.Errorf("attach: span %+v out of bounds (body len %d)", span, len(body))
	}
	return bytes.NewReader(body[span.Offset:span.End()]), nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./attach/ -v`
Expected: PASS (all attach tests).

- [ ] **Step 5: Commit**

```bash
git add attach/attach.go attach/attach_test.go
git commit -m "feat(attach): stream attachment bytes (base64/path/url/unknown)"
```

---

### Task 7: Robustness fuzz + REDACT-round-trip + coverage gate

**Files:**
- Create: `normalize/fuzz_test.go`
- Create: `enforce/roundtrip_test.go`
- Test: both above.

**Interfaces:**
- Consumes: `Normalize` (Tasks 3-5), `RewriteBody` (Task 2), `attach.Open` is not needed here.
- Produces: no new production code — proves invariants and locks coverage.

- [ ] **Step 1: Write the fuzz test (no-panic + spans in bounds)**

Create `normalize/fuzz_test.go`:
```go
package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

// FuzzNormalize asserts the parser never panics and never returns a span or
// attachment range outside Body, for arbitrary input against both providers.
func FuzzNormalize(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"user","content":"hi"}]}`))
	f.Add([]byte(`{"system":"s","messages":[{"role":"user","content":[{"type":"text","text":"t"}]}]}`))
	f.Add([]byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,YWJj"}}]}]}`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))

	check := func(t *testing.T, ir model.InterceptRequest) {
		for _, s := range ir.PromptSpans {
			if s.Offset < 0 || s.Len < 0 || s.End() > len(ir.Body) {
				t.Fatalf("prompt span %+v out of bounds (len %d)", s, len(ir.Body))
			}
		}
		for _, a := range ir.Attachments {
			if a.Kind == model.AttachInlineBase64 || a.Kind == model.AttachUnknown {
				if a.Span.Offset < 0 || a.Span.Len < 0 || a.Span.End() > len(ir.Body) {
					t.Fatalf("attachment span %+v out of bounds (len %d)", a.Span, len(ir.Body))
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, body []byte) {
		for _, target := range []model.Target{model.TargetOpenAI, model.TargetAnthropic} {
			ir, err := Normalize("f", model.SourceProxy, target, "host", "/v1/messages", body)
			if err != nil {
				continue // an error is a valid outcome; only panics/bad spans are bugs
			}
			check(t, ir)
		}
	})
}
```

- [ ] **Step 2: Run the fuzz test briefly**

Run: `go test ./normalize/ -run=Fuzz -fuzz=FuzzNormalize -fuzztime=20s`
Expected: PASS, no crashers written to `testdata/`.

- [ ] **Step 3: Write the REDACT round-trip test**

Create `enforce/roundtrip_test.go`:
```go
package enforce

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
)

// TestRedactRoundTrip proves the whole pipeline: normalize a real body to find a
// prompt span, redact that span, and confirm the rewritten body is still valid JSON.
func TestRedactRoundTrip(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"my key is SECRET"}]}`)
	ir, err := normalize.Normalize("id", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", body)
	if err != nil {
		t.Fatal(err)
	}
	if len(ir.PromptSpans) != 1 {
		t.Fatalf("want 1 span, got %+v", ir.PromptSpans)
	}
	var buf bytes.Buffer
	if err := RewriteBody(&buf, ir.Body, []model.Redaction{{Span: ir.PromptSpans[0]}}); err != nil {
		t.Fatal(err)
	}
	// Still valid JSON, and the content is fully replaced by the marker.
	var v struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("rewritten body invalid JSON: %v (%q)", err, buf.Bytes())
	}
	if v.Messages[0].Content != "[REDACTED]" {
		t.Fatalf("content = %q, want [REDACTED]", v.Messages[0].Content)
	}
}
```

- [ ] **Step 4: Run the coverage gate**

Run: `go test ./... -cover`
Expected: PASS for all packages; coverage at or near 100% for `model`, `normalize`, `enforce`, `attach`. If any package is materially below, add a table row to the relevant `_test.go` for the uncovered branch (e.g. an error path) and re-run. Inspect specifics with:
```bash
go test ./normalize/ -coverprofile=/tmp/cov.out && go tool cover -func=/tmp/cov.out
```

- [ ] **Step 5: Commit**

```bash
git add normalize/fuzz_test.go enforce/roundtrip_test.go
git commit -m "test: fuzz normalizer + REDACT round-trip; coverage gate"
```

---

## Self-Review

**Spec coverage** (against `2026-09-07-s0-pure-core-normalizer-enforcer-design.md`):
- §3 data model → Task 1. §4 normalizer (target detect, dispatch, spans, endpoint class, both providers, attachments incl. unknown) → Tasks 3/4/5. §5 attach streaming (base64/path/url) → Task 6. §6 enforcer (RewriteBody/BlockResponse/Notice, JSON-escape, bounds/overlap) → Task 2. §7 tests (table-driven, fuzz no-panic, REDACT re-parses valid, coverage) → Tasks 2-7. All covered.

**Placeholder scan:** every code step contains complete code; no TBD/TODO. The only deliberate temporaries are the two named parser stubs in Task 3, explicitly removed in Tasks 4 and 5.

**Type consistency:** `Normalize`, `parseOpenAI`, `parseAnthropic`, `classifyURL`, `spanCollector.addText/addAttachment/spanOf`, `subsliceOffset`, `RewriteBody`, `BlockResponse`, `Notice`, `attach.Open`, `attach.ErrUnresolved`, `errBadBody` are named identically everywhere they appear. `Span.End()` used consistently for bounds. `model.*` enum names match Task 1.
