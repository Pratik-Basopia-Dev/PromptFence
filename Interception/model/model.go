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
	// The four capture surfaces (see docs/architecture.md §3). Every surface
	// feeds the same normalize -> Evaluate -> enforce core; Source only tags
	// which surface a request arrived on, for routing config and logs.
	SourceLocalGateway Source = "local_gateway" // base_url redirect -> loopback reverse-proxy gateway
	SourceProxy        Source = "proxy"         // scoped HTTPS MITM proxy (the only surface needing a CA)
	SourceBrowser      Source = "browser"       // browser extension -> cert-free ingest endpoint
	SourceMCP          Source = "mcp"           // MCP client redirect -> cert-free ingest endpoint
)

// SourceFromString maps a capture-surface tag (e.g. an X-PromptFence-Source
// header value) to its Source. ok is false for an unrecognized tag, so callers
// can fail closed rather than silently mislabel a request.
func SourceFromString(s string) (src Source, ok bool) {
	switch Source(s) {
	case SourceLocalGateway, SourceProxy, SourceBrowser, SourceMCP:
		return Source(s), true
	default:
		return "", false
	}
}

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
	EndpointCompletion EndpointClass = "completion" // legacy/completion path (sync tier)
	EndpointChat       EndpointClass = "chat"       // chat/messages path (sync tier)
	EndpointDocument   EndpointClass = "document"   // reserved: large-document async tier (docs/architecture.md §6)
)

// Span is a byte range into a buffer (usually InterceptRequest.Body).
// It is zero-copy: it points at bytes we already hold, it does not copy them.
// In C++ terms it is like a {pointer_offset, length} view over the buffer.
//
// CONTRACT FOR S1: a PromptSpan covers the *raw JSON string bytes* as they sit in
// Body, still JSON-escaped. A newline is the two bytes backslash-n, not 0x0A, and
// a character written as a backslash-u escape occupies six bytes for one rune.
// S1 MUST JSON-unescape a span's bytes before matching against it. Matching the
// raw bytes lets a caller evade detection by escaping characters the provider will
// happily unescape: a word with one letter written as a backslash-u escape reads
// as that word to the model but not to a raw-byte matcher. Redaction spans travel
// back in the same raw coordinate space, so an unescaping matcher must map its hit
// offsets back to raw offsets; enforce.RewriteBody re-escapes only the replacement
// bytes it writes, never the surrounding body.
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
