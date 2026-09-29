package transport

import (
	"encoding/base64"
	"fmt"

	"github.com/promptfence/s0/model"
)

// shmPayload is one pf_data entry: the bytes S2 will extract, plus the MIME and
// filename hints that go in the descriptor.
type shmPayload struct {
	data     []byte
	mime     []byte
	filename []byte
}

// submitPayloads decides what S2 actually receives for one intercept.
//
// With inline attachments, each one becomes its own entry carrying the DECODED
// file bytes. Submitting ir.Body instead would hand S2 the JSON envelope while
// labelling it with the attachment's MIME — S2 would be told "application/pdf"
// and given JSON — and the base64 payload would be extracted as text noise.
//
// With no inline attachments there is nothing to decode, so the body goes as-is
// and S2 sniffs its own MIME.
//
// Attachments S0 cannot produce bytes for are skipped here, not silently
// accepted: AttachPath would mean reading the user's disk, AttachExternalURL
// would mean fetching a remote reference (both out of S0's remit), and
// AttachUnknown had no recognizable payload. They stay in ir.Attachments, so a
// policy engine can still refuse a request it was unable to inspect.
func submitPayloads(ir model.InterceptRequest) ([]shmPayload, error) {
	var out []shmPayload

	for i := range ir.Attachments {
		a := ir.Attachments[i]
		if a.Kind != model.AttachInlineBase64 {
			continue
		}
		data, err := decodeInlineAttachment(ir.Body, a)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			continue
		}
		out = append(out, shmPayload{
			data:     data,
			mime:     []byte(a.MIME),
			filename: []byte(a.Name),
		})
	}

	if len(out) == 0 {
		// No decodable attachment: hand S2 the body and let it sniff.
		return []shmPayload{{data: ir.Body}}, nil
	}
	if len(out) > maxSubmitBatch {
		return nil, fmt.Errorf("transport: %d attachments exceeds max %d",
			len(out), maxSubmitBatch)
	}
	return out, nil
}

// decodeInlineAttachment base64-decodes the attachment's span out of body.
//
// normalize spans the payload of a `data:<mime>;base64,<payload>` URI, so the
// span is the base64 text alone. Standard encoding with padding is what data
// URIs use; RawStdEncoding is accepted as a fallback because an unpadded
// payload is a plausible producer bug and rejecting it outright would drop a
// file from inspection.
func decodeInlineAttachment(body []byte, a model.AttachmentRef) ([]byte, error) {
	if a.Span.Len <= 0 {
		return nil, nil
	}
	if a.Span.Offset < 0 || a.Span.End() > len(body) {
		return nil, fmt.Errorf("transport: attachment span [%d,%d) outside body (%d bytes)",
			a.Span.Offset, a.Span.End(), len(body))
	}
	enc := body[a.Span.Offset:a.Span.End()]

	// Pick the encoding from the length instead of decoding twice. The fallback
	// used to run as an error path: a full-size buffer was allocated, partially
	// written by the failed StdEncoding.Decode, then dropped for a second full-size
	// buffer — ~6 MiB of immediate garbage and a wasted pass over the payload, on
	// the path the comment above says to expect. The length settles it with no
	// guessing: padded base64 is always a multiple of 4 characters, so a remainder
	// of 2 or 3 is the unpadded form and nothing else. A remainder of 1 is not a
	// legal base64 length in either form, and is left to StdEncoding so the error
	// names the encoding a data URI is specified to use.
	enc64 := base64.StdEncoding
	if r := len(enc) % 4; r == 2 || r == 3 {
		enc64 = base64.RawStdEncoding
	}
	// Sized from the chosen encoding, not the padded one: RawStdEncoding yields up
	// to 2 bytes MORE than StdEncoding for the same input length, and Decode writes
	// three bytes at a time without a bounds check.
	data := make([]byte, enc64.DecodedLen(len(enc)))
	n, err := enc64.Decode(data, enc)
	if err != nil {
		return nil, fmt.Errorf("transport: attachment base64 decode: %w", err)
	}
	return data[:n], nil
}
