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
