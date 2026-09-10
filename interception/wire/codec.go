package wire

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/promptfence/s0/model"
)

// ErrDecode is returned for any malformed message payload.
var ErrDecode = errors.New("wire: malformed message")

// ---- encoder ------------------------------------------------------------

// enc is an append-only binary encoder. It never fails; growth is the caller's
// concern (payloads are bounded by the frame limit at write time).
type enc struct{ b []byte }

// uvarint appends an unsigned varint (used for lengths and counts).
func (e *enc) uvarint(x uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], x)
	e.b = append(e.b, tmp[:n]...)
}

// varint appends a signed varint (used for span offsets/lengths, which may be
// negative in a hostile message and are validated downstream).
func (e *enc) varint(x int64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutVarint(tmp[:], x)
	e.b = append(e.b, tmp[:n]...)
}

// bytes appends a length-prefixed byte slice.
func (e *enc) bytes(b []byte) {
	e.uvarint(uint64(len(b)))
	e.b = append(e.b, b...)
}

// str appends a length-prefixed string.
func (e *enc) str(s string) {
	e.uvarint(uint64(len(s)))
	e.b = append(e.b, s...)
}

// ---- decoder ------------------------------------------------------------

// dec is a bounds-checked cursor over a payload. Every read validates against
// the remaining bytes, so a bogus length can only ever produce ErrDecode.
type dec struct {
	b   []byte
	pos int
}

// remaining reports how many undecoded bytes are left in the payload.
func (d *dec) remaining() int { return len(d.b) - d.pos }

// uvarint reads an unsigned varint, erroring on a truncated/overlong encoding.
func (d *dec) uvarint() (uint64, error) {
	x, n := binary.Uvarint(d.b[d.pos:])
	if n <= 0 {
		return 0, fmt.Errorf("%w: bad uvarint", ErrDecode)
	}
	d.pos += n
	return x, nil
}

// varint reads a signed varint, erroring on a truncated/overlong encoding.
func (d *dec) varint() (int64, error) {
	x, n := binary.Varint(d.b[d.pos:])
	if n <= 0 {
		return 0, fmt.Errorf("%w: bad varint", ErrDecode)
	}
	d.pos += n
	return x, nil
}

// raw returns a sub-slice of the payload of length n, advancing the cursor. The
// returned slice aliases the payload buffer — safe because payload buffers are
// per-frame and not reused.
func (d *dec) raw() ([]byte, error) {
	n, err := d.uvarint()
	if err != nil {
		return nil, err
	}
	if n > uint64(d.remaining()) {
		return nil, fmt.Errorf("%w: length %d exceeds remaining %d", ErrDecode, n, d.remaining())
	}
	out := d.b[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return out, nil
}

// str reads a length-prefixed string, copying it so it outlives the payload buffer.
func (d *dec) str() (string, error) {
	b, err := d.raw()
	if err != nil {
		return "", err
	}
	return string(b), nil // string() copies; safe to keep after buffer reuse
}

// count reads a slice length and rejects any value larger than the bytes left,
// since every element consumes at least one byte.
func (d *dec) count() (int, error) {
	n, err := d.uvarint()
	if err != nil {
		return 0, err
	}
	if n > uint64(d.remaining()) {
		return 0, fmt.Errorf("%w: element count %d exceeds remaining %d", ErrDecode, n, d.remaining())
	}
	return int(n), nil
}

// capHint bounds the capacity we pre-allocate from an attacker-influenced count.
// Even though count() rejects n > remaining bytes, each element's struct is far
// larger than its minimum 1-byte encoding, so pre-sizing make([]T, 0, n) from a
// maxed count would amplify a single frame into a huge allocation. We cap the
// initial capacity and let append grow to the number of elements that actually
// decode (itself bounded by the frame size).
const maxPrealloc = 1024

// capHint clamps a decoded element count to a safe pre-allocation size.
func capHint(n int) int {
	if n > maxPrealloc {
		return maxPrealloc
	}
	return n
}

// ---- Hello / HelloAck ---------------------------------------------------

// EncodeHello builds the Hello payload: protocol version + auth token.
func EncodeHello(token string) []byte {
	e := enc{}
	e.uvarint(version)
	e.str(token)
	return e.b
}

// DecodeHello parses a Hello payload.
func DecodeHello(payload []byte) (ver uint64, token string, err error) {
	d := dec{b: payload}
	if ver, err = d.uvarint(); err != nil {
		return 0, "", err
	}
	if token, err = d.str(); err != nil {
		return 0, "", err
	}
	return ver, token, nil
}

// EncodeHelloAck builds a 1-byte ack payload.
func EncodeHelloAck(status byte) []byte { return []byte{status} }

// DecodeHelloAck parses an ack payload.
func DecodeHelloAck(payload []byte) (byte, error) {
	if len(payload) != 1 {
		return 0, fmt.Errorf("%w: hello-ack length %d", ErrDecode, len(payload))
	}
	return payload[0], nil
}

// ---- Error --------------------------------------------------------------

// EncodeError builds an error payload carrying a short, content-free message.
func EncodeError(msg string) []byte {
	e := enc{}
	e.str(msg)
	return e.b
}

// DecodeError parses an error payload.
func DecodeError(payload []byte) (string, error) {
	d := dec{b: payload}
	return d.str()
}

// ---- InterceptRequest ---------------------------------------------------

// EncodeRequest serializes an InterceptRequest.
func EncodeRequest(ir model.InterceptRequest) []byte {
	e := enc{}
	e.str(ir.ID)
	e.str(string(ir.Source))
	e.str(string(ir.Target))
	e.str(string(ir.Endpoint))
	e.str(ir.Host)
	e.str(ir.Path)
	e.str(ir.Model)
	e.bytes(ir.Body)

	e.uvarint(uint64(len(ir.PromptSpans)))
	for _, s := range ir.PromptSpans {
		e.varint(int64(s.Offset))
		e.varint(int64(s.Len))
	}

	e.uvarint(uint64(len(ir.Attachments)))
	for _, a := range ir.Attachments {
		e.str(a.Name)
		e.str(a.MIME)
		e.str(string(a.Kind))
		e.varint(int64(a.Span.Offset))
		e.varint(int64(a.Span.Len))
		e.str(a.Path)
		e.str(a.URL)
	}
	return e.b
}

// DecodeRequest parses an InterceptRequest. Body aliases the payload buffer.
func DecodeRequest(payload []byte) (model.InterceptRequest, error) {
	d := dec{b: payload}
	var ir model.InterceptRequest
	var err error

	if ir.ID, err = d.str(); err != nil {
		return ir, err
	}
	var s string
	if s, err = d.str(); err != nil {
		return ir, err
	}
	ir.Source = model.Source(s)
	if s, err = d.str(); err != nil {
		return ir, err
	}
	ir.Target = model.Target(s)
	if s, err = d.str(); err != nil {
		return ir, err
	}
	ir.Endpoint = model.EndpointClass(s)
	if ir.Host, err = d.str(); err != nil {
		return ir, err
	}
	if ir.Path, err = d.str(); err != nil {
		return ir, err
	}
	if ir.Model, err = d.str(); err != nil {
		return ir, err
	}
	if ir.Body, err = d.raw(); err != nil {
		return ir, err
	}

	n, err := d.count()
	if err != nil {
		return ir, err
	}
	ir.PromptSpans = make([]model.Span, 0, capHint(n))
	for i := 0; i < n; i++ {
		sp, err := decodeSpan(&d)
		if err != nil {
			return ir, err
		}
		ir.PromptSpans = append(ir.PromptSpans, sp)
	}

	n, err = d.count()
	if err != nil {
		return ir, err
	}
	ir.Attachments = make([]model.AttachmentRef, 0, capHint(n))
	for i := 0; i < n; i++ {
		var a model.AttachmentRef
		if a.Name, err = d.str(); err != nil {
			return ir, err
		}
		if a.MIME, err = d.str(); err != nil {
			return ir, err
		}
		if s, err = d.str(); err != nil {
			return ir, err
		}
		a.Kind = model.AttachmentKind(s)
		if a.Span, err = decodeSpan(&d); err != nil {
			return ir, err
		}
		if a.Path, err = d.str(); err != nil {
			return ir, err
		}
		if a.URL, err = d.str(); err != nil {
			return ir, err
		}
		ir.Attachments = append(ir.Attachments, a)
	}
	return ir, nil
}

// ---- Verdict ------------------------------------------------------------

// EncodeVerdict serializes a Verdict.
func EncodeVerdict(v model.Verdict) []byte {
	e := enc{}
	e.str(string(v.Action))
	e.str(v.Reason)

	e.uvarint(uint64(len(v.Redactions)))
	for _, r := range v.Redactions {
		e.varint(int64(r.Span.Offset))
		e.varint(int64(r.Span.Len))
		e.bytes(r.Replacement)
	}

	e.uvarint(uint64(len(v.Findings)))
	for _, f := range v.Findings {
		e.str(f.Category)
		e.str(f.Rule)
	}
	return e.b
}

// DecodeVerdict parses a Verdict. Replacement bytes are copied so the verdict
// outlives the payload buffer.
func DecodeVerdict(payload []byte) (model.Verdict, error) {
	d := dec{b: payload}
	var v model.Verdict
	var s string
	var err error

	if s, err = d.str(); err != nil {
		return v, err
	}
	v.Action = model.Action(s)
	if v.Reason, err = d.str(); err != nil {
		return v, err
	}

	n, err := d.count()
	if err != nil {
		return v, err
	}
	v.Redactions = make([]model.Redaction, 0, capHint(n))
	for i := 0; i < n; i++ {
		var r model.Redaction
		if r.Span, err = decodeSpan(&d); err != nil {
			return v, err
		}
		raw, err := d.raw()
		if err != nil {
			return v, err
		}
		if len(raw) > 0 {
			r.Replacement = append([]byte(nil), raw...) // copy: outlives payload
		}
		v.Redactions = append(v.Redactions, r)
	}

	n, err = d.count()
	if err != nil {
		return v, err
	}
	v.Findings = make([]model.FindingMeta, 0, capHint(n))
	for i := 0; i < n; i++ {
		var f model.FindingMeta
		if f.Category, err = d.str(); err != nil {
			return v, err
		}
		if f.Rule, err = d.str(); err != nil {
			return v, err
		}
		v.Findings = append(v.Findings, f)
	}
	return v, nil
}

// decodeSpan reads a {offset,len} span. Values are not range-checked here; the
// server's validateRequest and enforce.RewriteBody bound them against the body.
func decodeSpan(d *dec) (model.Span, error) {
	off, err := d.varint()
	if err != nil {
		return model.Span{}, err
	}
	ln, err := d.varint()
	if err != nil {
		return model.Span{}, err
	}
	return model.Span{Offset: int(off), Len: int(ln)}, nil
}
