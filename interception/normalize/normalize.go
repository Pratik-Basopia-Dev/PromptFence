// Package normalize parses a captured request body into a provider-agnostic
// model.InterceptRequest. It records byte SPANS into the original body rather than
// copying text out, which keeps the happy path allocation-free.
package normalize

import (
	"fmt"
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
	off := int(uintptr(unsafe.Pointer(&sub[0])) - uintptr(unsafe.Pointer(&parent[0])))
	// Belt-and-suspenders: the whole design assumes sub aliases parent. If a
	// caller (or a future jsonparser change) ever passes a non-aliased slice,
	// this arithmetic yields a garbage offset that would later slice out of
	// bounds — and the inprocess engine indexes Body[span] with no bounds check.
	// Assert the invariant so the break fails loud (the gateway recovers it as a
	// fail-closed refusal) rather than silently producing a bad span.
	if off < 0 || off+len(sub) > len(parent) {
		panic("normalize: sub-slice does not alias parent (jsonparser aliasing invariant broken)")
	}
	return off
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

// DetectTarget maps a host to a known provider, or TargetUnknown. Exported so
// callers (e.g. the gateway) can resolve a target from an upstream URL host.
func DetectTarget(host string) model.Target { return detectTarget(host) }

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
// Empty inline payloads are skipped (mirrors how addText skips empty text).
func (c *spanCollector) addAttachment(ref model.AttachmentRef) {
	// Skip inline attachments with empty payloads (Span.Len == 0 would misleadingly point at Body start).
	if ref.Kind == model.AttachInlineBase64 && ref.Span.Len == 0 {
		return
	}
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

// errBadBody is the single error type parsers return for unparseable input.
func errBadBody(provider, why string) error {
	return fmt.Errorf("normalize: %s: %s", provider, why)
}
