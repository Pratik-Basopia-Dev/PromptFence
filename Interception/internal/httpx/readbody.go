package httpx

import (
	"bytes"
	"errors"
	"io"
	"net/http"
)

// ErrBodyTooLarge is returned by ReadBodyLimited when the body exceeds the cap.
// Callers map it to 413 and distinguish it from a transport read error.
var ErrBodyTooLarge = errors.New("httpx: request body exceeds limit")

// readBodyInitialCap is the buffer every read starts with when Content-Length is
// absent or untrustworthy. Provider chat bodies are a few KiB, so this covers the
// common case in one allocation without committing maxBytes up front (which a
// flood of empty requests would turn into max_inflight x max_body_bytes of RSS for
// no reason).
const readBodyInitialCap = 8 << 10 // 8 KiB

// ReadBody reads r.Body into a single buffer, bounded by maxBytes.
//
// It exists so the three surfaces that buffer a request body (gateway, checksvc,
// mitm proxy) share one implementation, and to avoid io.ReadAll's growth pattern:
// ReadAll starts at 512 bytes and doubles, so an 8 MiB body costs ~14 reallocations
// and copies, and peaks at ~1.5x the body in live bytes just before the last copy
// is handed off. On the low-end laptops S0 runs on that is wasted CPU and GC
// pressure on the request path. Content-Length (clamped to maxBytes+1, so it can
// never be used to make us allocate more than the cap allows) sizes the buffer up
// front instead; the +1 keeps the over-limit case detectable rather than silently
// truncated.
//
// maxBytes <= 0 means unbounded. On success the returned slice is the whole body;
// an over-limit body returns the MaxBytesReader error, which callers map to 413.
func ReadBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	src := r.Body
	if maxBytes > 0 {
		src = http.MaxBytesReader(w, r.Body, maxBytes)
	}

	capacity := int64(readBodyInitialCap)
	// ContentLength is -1 when unknown (chunked) and is attacker-controlled, so it
	// only ever shrinks the allocation, never grows it past the cap.
	if cl := r.ContentLength; cl > 0 {
		capacity = cl + 1 // +1 so a body exactly at the cap needs no regrow
		if maxBytes > 0 && capacity > maxBytes+1 {
			capacity = maxBytes + 1
		}
	}

	buf := bytes.NewBuffer(make([]byte, 0, capacity))
	if _, err := buf.ReadFrom(src); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ReadBodyLimited is ReadBody for a body that is not attached to a
// ResponseWriter (the MITM proxy hands goproxy a *http.Request whose writer it
// does not own). It applies the same bound with io.LimitReader plus a one-byte
// overshoot probe, because LimitReader reports EOF rather than an error when the
// limit is hit — silently truncating a body would mean inspecting less than we
// forward.
func ReadBodyLimited(body io.Reader, contentLength, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return io.ReadAll(body)
	}
	capacity := int64(readBodyInitialCap)
	if contentLength > 0 {
		capacity = contentLength + 1
		if capacity > maxBytes+1 {
			capacity = maxBytes + 1
		}
	}
	buf := bytes.NewBuffer(make([]byte, 0, capacity))
	// maxBytes+1: reading one byte past the cap is how we tell "exactly at the
	// limit" (allowed) from "over the limit" (refused).
	if _, err := buf.ReadFrom(io.LimitReader(body, maxBytes+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > maxBytes {
		return nil, ErrBodyTooLarge
	}
	return buf.Bytes(), nil
}
