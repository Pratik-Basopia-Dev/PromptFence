// Package normalize parses a captured request body into a provider-agnostic
// model.InterceptRequest. It records byte SPANS into the original body rather than
// copying text out, which keeps the happy path allocation-free.
package normalize

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// Per-request span/attachment ceilings.
//
// Span count is NOT bounded by max_body_bytes in any useful way: an 8 MiB body of
// `{"role":"user","content":"x"}` elements yields ~200k spans, and each one is
// re-materialized downstream as a heap-allocated *pb.Span by transport/convert.go
// (~48 B each) plus the model.Span itself — tens of MB of allocation, per
// request, from a body we already capped. These ceilings keep the cost of a
// hostile body proportional to something we chose. Exceeding them fails closed:
// we will not inspect part of a request and forward the rest.
const (
	maxSpans       = 65536
	maxAttachments = 1024
)

var (
	errTooManySpans       = errors.New("too many text spans")
	errTooManyAttachments = errors.New("too many attachments")
)

// spanCollector accumulates spans/attachments into an InterceptRequest while a
// parser walks the body. It centralizes the offset math so the parsers stay simple.
// Once over a ceiling it records err; parsers check overflowed() to stop early and
// Normalize turns it into a fail-closed error.
type spanCollector struct {
	ir  *model.InterceptRequest
	err error
}

// addText records a text run. val must be a sub-slice of ir.Body (as jsonparser
// returns). Empty runs are skipped — they carry no data to inspect or redact.
func (c *spanCollector) addText(val []byte) {
	if len(val) == 0 || c.err != nil {
		return
	}
	if len(c.ir.PromptSpans) >= maxSpans {
		c.err = errTooManySpans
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
	if c.err != nil {
		return
	}
	// Skip inline attachments with empty payloads (Span.Len == 0 would misleadingly point at Body start).
	if ref.Kind == model.AttachInlineBase64 && ref.Span.Len == 0 {
		return
	}
	if len(c.ir.Attachments) >= maxAttachments {
		c.err = errTooManyAttachments
		return
	}
	c.ir.Attachments = append(c.ir.Attachments, ref)
}

// overflowed reports whether a ceiling was hit, so a parser walk can stop instead
// of scanning the rest of a hostile body.
func (c *spanCollector) overflowed() bool { return c.err != nil }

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
	case model.TargetAnthropic, model.TargetOpenAI:
		// SECURITY (parser-differential defense): before span-scanning a
		// known-provider body with jsonparser (which is lenient and takes the
		// FIRST match for a key), reject anything a real provider backend could
		// interpret differently from us. jsonparser would scan the first
		// `messages` array while a last-wins backend sends a second one — the
		// bytes we inspect would not be the bytes that leave. strictJSON fails
		// closed on invalid JSON and on any duplicate object key, closing that
		// differential. The caller treats the error as a block.
		if err := strictJSON(body); err != nil {
			return model.InterceptRequest{}, errBadBody(string(target), err.Error())
		}
		var perr error
		if target == model.TargetAnthropic {
			perr = parseAnthropic(c)
		} else {
			perr = parseOpenAI(c)
		}
		if perr != nil {
			return model.InterceptRequest{}, perr
		}
		// A body that blew a span/attachment ceiling is refused rather than
		// truncated: inspecting the first 65536 spans and forwarding the rest
		// unexamined would be a silent detection bypass.
		if c.err != nil {
			return model.InterceptRequest{}, errBadBody(string(target), c.err.Error())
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
//
// DLP: `why` must be a FIXED classification chosen by the code, never anything
// derived from the body. Normalize errors are logged with zap.Error by every
// surface, and the request body is prompt/secret material — echoing even a key
// name or a quoted fragment into it would write user content to disk. Every
// caller in this package passes a literal.
func errBadBody(provider, why string) error {
	return fmt.Errorf("normalize: %s: %s", provider, why)
}

// strictJSON limits. maxJSONDepth bounds container nesting (and therefore the
// frame stack); real provider bodies nest ~5 deep, so anything past this is
// adversarial. inlineKeys is how many keys per object are tracked by linear scan
// before a map is allocated — provider objects have a handful of keys, so the
// common case allocates no map at all.
const (
	maxJSONDepth = 64
	inlineKeys   = 12
)

// jsonFrame is one open container in the strictJSON walk. isObject distinguishes
// `{` from `[`; expectKey tracks whether the next string token is a key.
// Duplicate detection keeps the first inlineKeys names inline and only spills to
// a map for unusually wide objects.
type jsonFrame struct {
	isObject  bool
	expectKey bool
	n         int
	inline    [inlineKeys]string
	spill     map[string]struct{}
}

// reset re-arms a frame for reuse. The spill map (if any) is cleared rather than
// dropped so a body full of sibling objects reuses one allocation.
func (f *jsonFrame) reset(isObject bool) {
	f.isObject = isObject
	f.expectKey = isObject
	f.n = 0
	f.inline = [inlineKeys]string{}
	if f.spill != nil {
		clear(f.spill)
	}
}

// addKey records key and reports false if it is a duplicate within this object.
func (f *jsonFrame) addKey(key string) bool {
	limit := f.n
	if limit > inlineKeys {
		limit = inlineKeys
	}
	for i := 0; i < limit; i++ {
		if f.inline[i] == key {
			return false
		}
	}
	if f.spill != nil {
		if _, dup := f.spill[key]; dup {
			return false
		}
	}
	if f.n < inlineKeys {
		f.inline[f.n] = key
	} else {
		if f.spill == nil {
			f.spill = make(map[string]struct{}, inlineKeys)
		}
		f.spill[key] = struct{}{}
	}
	f.n++
	return true
}

// strictJSON rejects any body that a lenient scanner (jsonparser) and a strict
// last-wins provider backend could interpret differently. It fails closed on:
//   - invalid JSON (trailing garbage, truncation, bad syntax),
//   - a duplicate key within ANY object — the classic parser-differential
//     bypass, where we scan the first occurrence and the backend keeps the last,
//     and
//   - nesting deeper than maxJSONDepth.
//
// It walks the full token stream once with encoding/json's decoder — once, not
// twice: an earlier version prefixed a json.Valid call, which scanned every byte of
// the body a second time for the two things the walk alone misses. Those are
// handled inline instead (see the `completed` flag below), because on a low-end
// laptop a redundant full pass over an 8 MiB body is milliseconds of CPU on the
// request path.
//
// Allocation: the frame stack is reused across sibling containers, so a body like
// `{"messages":[{},{},{}, … ]}` walks in O(depth) memory rather than allocating a
// frame plus a map per object — an 8 MiB body of empty objects would otherwise
// allocate ~2.7M maps (hundreds of MB) inside a single request.
//
// DLP: every error returned here is a fixed string. It must never quote a key or
// value — see errBadBody.
func strictJSON(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	// stack holds depth frames; len(stack) is the current depth and cap(stack)
	// retains frames (and their spill maps) for reuse by later siblings.
	stack := make([]jsonFrame, 0, 8)
	push := func(isObject bool) error {
		if len(stack) >= maxJSONDepth {
			return errors.New("JSON nesting too deep")
		}
		if len(stack) < cap(stack) {
			stack = stack[:len(stack)+1] // reuse the frame (and its spill map)
		} else {
			stack = append(stack, jsonFrame{})
		}
		stack[len(stack)-1].reset(isObject)
		return nil
	}

	// afterValue flips the enclosing object back to expecting a key once a
	// complete value (scalar or nested container) has been consumed.
	afterValue := func() {
		if n := len(stack); n > 0 && stack[n-1].isObject {
			stack[n-1].expectKey = true
		}
	}

	// completed is set once one whole top-level value has been consumed. The
	// decoder is a *stream* decoder, so on its own it happily reads `{}{}` or `1 2`
	// as two values and reports no error — a body a strict provider backend would
	// reject, and the kind of ambiguity this function exists to refuse. It also
	// returns a bare io.EOF for a truncated body (`{"a":1`), so requiring
	// completed==true at EOF is what catches truncation and an empty body.
	completed := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			// json.SyntaxError text can quote the offending input; report a class.
			return errors.New("invalid JSON body")
		}
		if completed {
			return errors.New("invalid JSON body") // trailing content
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				if err := push(true); err != nil {
					return err
				}
			case '[':
				if err := push(false); err != nil {
					return err
				}
			case '}', ']':
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					completed = true
				}
				afterValue()
			}
			continue
		}
		if len(stack) == 0 {
			completed = true // a bare top-level scalar
			continue
		}
		// A scalar or string token. If it names a key in the current object,
		// check it for duplication; otherwise it is a value.
		if n := len(stack); n > 0 {
			f := &stack[n-1]
			if f.isObject && f.expectKey {
				key, _ := tok.(string)
				if !f.addKey(key) {
					return errors.New("duplicate object key")
				}
				f.expectKey = false
				continue
			}
		}
		afterValue()
	}
	if !completed {
		// Truncated inside a container, or nothing but whitespace.
		return errors.New("invalid JSON body")
	}
	return nil
}
