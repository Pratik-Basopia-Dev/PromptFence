// Package normalize parses a captured request body into a provider-agnostic
// model.InterceptRequest. It records byte SPANS into the original body rather than
// copying text out, which keeps the happy path allocation-free.
package normalize

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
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
// `{` from `[`. Duplicate detection keeps the first inlineKeys names inline and
// only spills to a map for unusually wide objects.
//
// Names are held as byte slices, not strings, because an unescaped key is a
// sub-slice of the body and comparing those needs no copy: an 8 MiB body of small
// message objects carries ~420k keys, and a string per key is ~420k allocations
// inside one request. Only a key that needs unescaping owns its bytes. The slices
// never outlive the scan, and the body is not written during it.
type jsonFrame struct {
	isObject bool
	n        int
	inline   [inlineKeys][]byte
	spill    map[string]struct{}
}

// reset re-arms a frame for reuse. The spill map (if any) is cleared rather than
// dropped so a body full of sibling objects reuses one allocation.
func (f *jsonFrame) reset(isObject bool) {
	f.isObject = isObject
	f.n = 0
	f.inline = [inlineKeys][]byte{}
	if f.spill != nil {
		clear(f.spill)
	}
}

// addKey records key (already unescaped) and reports false if it is a duplicate
// within this object.
func (f *jsonFrame) addKey(key []byte) bool {
	limit := f.n
	if limit > inlineKeys {
		limit = inlineKeys
	}
	for i := 0; i < limit; i++ {
		if bytes.Equal(f.inline[i], key) {
			return false
		}
	}
	if f.spill != nil {
		// string(key) in a map index does not allocate: the compiler looks the bytes
		// up directly.
		if _, dup := f.spill[string(key)]; dup {
			return false
		}
	}
	if f.n < inlineKeys {
		f.inline[f.n] = key
	} else {
		if f.spill == nil {
			f.spill = make(map[string]struct{}, inlineKeys)
		}
		f.spill[string(key)] = struct{}{}
	}
	f.n++
	return true
}

// The three failure classes strictJSON reports. DLP: they are fixed strings and
// must stay that way — they are logged, and a message derived from the body would
// write prompt material to disk (see errBadBody).
var (
	errInvalidJSON  = errors.New("invalid JSON body")
	errDuplicateKey = errors.New("duplicate object key")
	errJSONTooDeep  = errors.New("JSON nesting too deep")
)

// JSON literals, compared as bytes so no token is ever materialized.
var (
	litTrue  = []byte("true")
	litFalse = []byte("false")
	litNull  = []byte("null")
)

// strictJSON rejects any body that a lenient scanner (jsonparser) and a strict
// last-wins provider backend could interpret differently. It fails closed on:
//   - invalid JSON (trailing garbage, truncation, bad syntax),
//   - a duplicate key within ANY object — the classic parser-differential
//     bypass, where we scan the first occurrence and the backend keeps the last,
//     and
//   - nesting deeper than maxJSONDepth.
//
// It is a hand-rolled single-pass scanner rather than a walk over
// json.Decoder.Token, because Token materializes what it reads: for a string VALUE
// it falls into dec.Decode(&any), which buffers the whole value and does an
// unconditional string(s) copy. MEASURED on 8 MiB bodies (BenchmarkStrictJSON* and
// their Reference counterparts): 70.9 ms and 41.9 MB allocated for one large base64
// attachment, 500.5 ms and 5.9M allocations for ~210k small message objects — the
// second being a body that is then REFUSED at the span ceiling anyway, so the
// ceiling protected nothing against the cost of scanning it. The scanner validates
// the same grammar in ~10 ms and ~28 ms with zero allocations: values are never
// copied, and an object key is a sub-slice of the body unless it needs unescaping.
//
// Parser parity is the contract, not a nicety: it must accept and reject exactly
// what the Token walk did, which means encoding/json's rules rather than a fresh
// reading of RFC 8259 — its escape syntax, its number grammar (no leading zero, no
// bare `.5`, no `1e`), its refusal of raw control characters inside strings, its
// tolerance of invalid UTF-8, and its unescaping of keys before they are compared.
// normalize's differential tests pin both directions.
//
// Allocation: the frame stack is reused across sibling containers, so a body like
// `{"messages":[{},{},{}, … ]}` walks in O(depth) memory rather than allocating a
// frame plus a map per object — an 8 MiB body of empty objects would otherwise
// allocate ~2.7M maps (hundreds of MB) inside a single request.
func strictJSON(body []byte) error {
	// stack holds depth frames; len(stack) is the current depth and cap(stack)
	// retains frames (and their spill maps) for reuse by later siblings.
	stack := make([]jsonFrame, 0, 8)
	push := func(isObject bool) error {
		if len(stack) >= maxJSONDepth {
			return errJSONTooDeep
		}
		if len(stack) < cap(stack) {
			stack = stack[:len(stack)+1] // reuse the frame (and its spill map)
		} else {
			stack = append(stack, jsonFrame{})
		}
		stack[len(stack)-1].reset(isObject)
		return nil
	}

	i := 0
	// value says a value must begin at i. When it is false, a complete value has
	// just been consumed, so only a comma, a matching close, or — at depth 0 — the
	// end of the body may follow.
	value := true
	for {
		if value {
			i = skipJSONSpace(body, i)
			if i >= len(body) {
				return errInvalidJSON // empty body, or truncated where a value was due
			}
			switch c := body[i]; c {
			case '{', '[':
				isObject := c == '{'
				if err := push(isObject); err != nil {
					return err
				}
				i = skipJSONSpace(body, i+1)
				if i >= len(body) {
					return errInvalidJSON
				}
				if (isObject && body[i] == '}') || (!isObject && body[i] == ']') {
					i++
					stack = stack[:len(stack)-1]
					value = false
					continue
				}
				if isObject {
					var err error
					if i, err = scanObjectKey(body, i, &stack[len(stack)-1]); err != nil {
						return err
					}
				}
				continue // the first member's value starts here
			case '"':
				var err error
				if i, err = scanJSONString(body, i); err != nil {
					return err
				}
			case 't':
				if !bytes.HasPrefix(body[i:], litTrue) {
					return errInvalidJSON
				}
				i += len(litTrue)
			case 'f':
				if !bytes.HasPrefix(body[i:], litFalse) {
					return errInvalidJSON
				}
				i += len(litFalse)
			case 'n':
				if !bytes.HasPrefix(body[i:], litNull) {
					return errInvalidJSON
				}
				i += len(litNull)
			default:
				var err error
				if i, err = scanJSONNumber(body, i); err != nil {
					return err
				}
			}
			value = false
			continue
		}

		if len(stack) == 0 {
			// Exactly one top-level value is allowed. `{}{}`, `1 2` and trailing
			// garbage are the ambiguity this function exists to refuse: a stream
			// decoder reads them as two values and reports no error at all, while a
			// provider backend rejects them or keeps a different one than we scanned.
			if i = skipJSONSpace(body, i); i != len(body) {
				return errInvalidJSON
			}
			return nil
		}
		i = skipJSONSpace(body, i)
		if i >= len(body) {
			return errInvalidJSON // truncated inside a container
		}
		f := &stack[len(stack)-1]
		switch body[i] {
		case ',':
			i++
			if f.isObject {
				var err error
				if i, err = scanObjectKey(body, i, f); err != nil {
					return err
				}
			}
			value = true
		case '}':
			if !f.isObject {
				return errInvalidJSON
			}
			i++
			stack = stack[:len(stack)-1]
		case ']':
			if f.isObject {
				return errInvalidJSON
			}
			i++
			stack = stack[:len(stack)-1]
		default:
			return errInvalidJSON
		}
	}
}

// skipJSONSpace advances past inter-token whitespace. The set is encoding/json's
// (space, tab, CR, LF) and no wider: accepting a form feed here would accept a body
// a provider rejects.
func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

// scanObjectKey validates `"name":` at i, records the name for duplicate detection,
// and returns the index where the member's value begins.
func scanObjectKey(b []byte, i int, f *jsonFrame) (int, error) {
	i = skipJSONSpace(b, i)
	if i >= len(b) || b[i] != '"' {
		return 0, errInvalidJSON // a non-string key, or a trailing comma
	}
	end, err := scanJSONString(b, i)
	if err != nil {
		return 0, err
	}
	key, ok := decodeJSONKey(b[i:end])
	if !ok {
		return 0, errInvalidJSON
	}
	if !f.addKey(key) {
		return 0, errDuplicateKey
	}
	i = skipJSONSpace(b, end)
	if i >= len(b) || b[i] != ':' {
		return 0, errInvalidJSON
	}
	return i + 1, nil
}

// decodeJSONKey returns a key (quoted, as scanned) in the form encoding/json would
// have produced, because duplicate detection compares DECODED names: to a backend
// `{"a":1,"a":2}` is one key twice, so it must be here too.
//
// The common case — no escape, valid UTF-8 — is the body's own bytes, no copy and
// no parsing. Anything else is handed to encoding/json itself rather than
// reimplemented, so a lone surrogate or an invalid UTF-8 byte folds to U+FFFD
// exactly as it did before; getting that subtly different is precisely how a
// duplicate key would slip through. Those keys own their bytes, which is why the
// caller must not assume the result aliases the body.
func decodeJSONKey(quoted []byte) ([]byte, bool) {
	inner := quoted[1 : len(quoted)-1]
	if bytes.IndexByte(inner, '\\') < 0 && utf8.Valid(inner) {
		return inner, true
	}
	var key string
	if err := json.Unmarshal(quoted, &key); err != nil {
		return nil, false
	}
	return []byte(key), true
}

// scanJSONString validates the string whose opening quote is at b[i] and returns
// the index just past its closing quote. It never builds a Go string: a value's
// text is not needed for either guarantee this function makes, and not copying it
// is the whole point.
//
// encoding/json's rules exactly: a raw byte below 0x20 is invalid, an escape must
// be one of "\/bfnrtu, and \u must be followed by four hex digits. Invalid UTF-8 is
// deliberately NOT rejected — encoding/json accepts it and substitutes U+FFFD when
// it materializes, which is a difference only unescapeJSONKey can observe.
func scanJSONString(b []byte, i int) (int, error) {
	i++ // opening quote
	for i < len(b) {
		switch c := b[i]; {
		case c == '"':
			return i + 1, nil
		case c == '\\':
			i++
			if i >= len(b) {
				return 0, errInvalidJSON
			}
			switch b[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				if i+4 >= len(b) {
					return 0, errInvalidJSON
				}
				for k := 1; k <= 4; k++ {
					if !isHexDigit(b[i+k]) {
						return 0, errInvalidJSON
					}
				}
				i += 5
			default:
				return 0, errInvalidJSON
			}
		case c < 0x20:
			return 0, errInvalidJSON
		default:
			i++
		}
	}
	return 0, errInvalidJSON // unterminated
}

// scanJSONNumber validates the number at b[i] and returns the index just past it.
// The grammar is JSON's, which encoding/json enforces and which is stricter than
// strconv: `01`, `+1`, `.5`, `5.` and `1e` are all invalid, and a body a provider
// would reject must not pass here.
func scanJSONNumber(b []byte, i int) (int, error) {
	if i < len(b) && b[i] == '-' {
		i++
	}
	switch {
	case i < len(b) && b[i] == '0':
		i++ // a leading zero stands alone: `01` is not a JSON number
	case i < len(b) && b[i] >= '1' && b[i] <= '9':
		for i < len(b) && isDigit(b[i]) {
			i++
		}
	default:
		return 0, errInvalidJSON
	}
	if i < len(b) && b[i] == '.' {
		i++
		if i >= len(b) || !isDigit(b[i]) {
			return 0, errInvalidJSON
		}
		for i < len(b) && isDigit(b[i]) {
			i++
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= len(b) || !isDigit(b[i]) {
			return 0, errInvalidJSON
		}
		for i < len(b) && isDigit(b[i]) {
			i++
		}
	}
	return i, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHexDigit(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
