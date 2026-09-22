package httpx

import (
	"net/http"
	"testing"
)

func TestStripHopByHop_RemovesFixedSet(t *testing.T) {
	h := http.Header{}
	// Every RFC 7230 §6.1 hop-by-hop header, plus a header a proxy must relay.
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive",
		"Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Set(name, "x")
	}
	h.Set("Authorization", "Bearer keep-me")
	h.Set("Content-Type", "application/json")

	StripHopByHop(h)

	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive",
		"Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		if v := h.Get(name); v != "" {
			t.Errorf("hop-by-hop header %q survived stripping: %q", name, v)
		}
	}
	if h.Get("Authorization") != "Bearer keep-me" {
		t.Errorf("end-to-end Authorization header was wrongly dropped")
	}
	if h.Get("Content-Type") != "application/json" {
		t.Errorf("end-to-end Content-Type header was wrongly dropped")
	}
}

func TestStripHopByHop_RemovesHeadersNamedInConnection(t *testing.T) {
	h := http.Header{}
	// A Connection header may enumerate further headers that are themselves
	// connection-specific and must be dropped (RFC 7230 §6.1).
	h.Set("Connection", "X-Custom-Hop, X-Another")
	h.Set("X-Custom-Hop", "secret")
	h.Set("X-Another", "also-secret")
	h.Set("X-Keep", "retained")

	StripHopByHop(h)

	if v := h.Get("X-Custom-Hop"); v != "" {
		t.Errorf("header named in Connection survived: X-Custom-Hop = %q", v)
	}
	if v := h.Get("X-Another"); v != "" {
		t.Errorf("header named in Connection survived: X-Another = %q", v)
	}
	if h.Get("X-Keep") != "retained" {
		t.Errorf("unrelated header X-Keep was wrongly dropped")
	}
	if v := h.Get("Connection"); v != "" {
		t.Errorf("Connection header itself survived: %q", v)
	}
}

func TestStripHopByHop_MultipleConnectionValues(t *testing.T) {
	h := http.Header{}
	// Connection can appear as repeated field lines; each may name a header.
	h.Add("Connection", "X-One")
	h.Add("Connection", "X-Two")
	h.Set("X-One", "1")
	h.Set("X-Two", "2")

	StripHopByHop(h)

	if v := h.Get("X-One"); v != "" {
		t.Errorf("X-One named across repeated Connection lines survived: %q", v)
	}
	if v := h.Get("X-Two"); v != "" {
		t.Errorf("X-Two named across repeated Connection lines survived: %q", v)
	}
}

func TestStripHopByHop_EmptyHeaderIsNoop(t *testing.T) {
	h := http.Header{}
	StripHopByHop(h) // must not panic on an empty header set
	if len(h) != 0 {
		t.Errorf("empty header set gained entries: %v", h)
	}
}
