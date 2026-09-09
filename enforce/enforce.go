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
//
// Replacement bytes are JSON-string-escaped, but overall JSON validity also
// requires each span to align to a JSON string-value boundary (as normalize's
// spans do); a span bisecting an escape sequence would break JSON.
func RewriteBody(w io.Writer, body []byte, redactions []model.Redaction) error {
	// Copy the slice before sorting so we do not mutate the caller's data.
	rs := make([]model.Redaction, len(redactions))
	copy(rs, redactions)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Span.Offset < rs[j].Span.Offset })

	// Validate: in-bounds and non-overlapping (adjacent is allowed).
	// The Offset > End() clause catches integer overflow: a hostile S1 could send
	// Offset/Len near math.MaxInt so that Offset+Len wraps negative, which would
	// otherwise slip past the End() > len(body) check and panic the write loop.
	prevEnd := 0
	for _, r := range rs {
		if r.Span.Offset < 0 || r.Span.Len < 0 || r.Span.Offset > r.Span.End() || r.Span.End() > len(body) {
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
		// Zero-length span is a no-op (don't inject markers into valid content).
		if r.Span.Len == 0 {
			continue
		}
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
