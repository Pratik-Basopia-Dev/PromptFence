// Package httpx holds small HTTP helpers shared by the in-path capture surfaces
// (gateway and mitm proxy) so their forwarding behavior stays identical.
package httpx

import (
	"net/http"
	"strings"
)

// hopByHop are the RFC 7230 §6.1 connection-specific headers a proxy must not
// forward. Any header named in a Connection header is also dropped.
var hopByHop = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// StripHopByHop removes connection-specific headers a proxy must not relay,
// including any listed in the Connection header, then the fixed hop-by-hop set.
func StripHopByHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for name := range hopByHop {
		h.Del(name)
	}
}
