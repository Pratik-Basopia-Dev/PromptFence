// Package gateway is the loopback capture path (parent design §4.1). It reads an
// AI request, normalizes it, asks its Verdicter (S1) for a Verdict, enforces the
// verdict on the wire, and forwards to the real upstream.
//
// Invariants:
//   - Fail-closed: every error path refuses and never contacts the upstream.
//   - Egress-only: the upstream response streams back untouched.
//   - Leak-free: logs and error bodies never contain prompt/attachment content.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/enforce"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
	"go.uber.org/zap"
)

// noticeHeader carries the developer-facing WARN/REDACT message.
const noticeHeader = "X-PromptFence-Notice"

// blockedHeader marks any PromptFence-originated refusal (block or fail-closed).
const blockedHeader = "X-PromptFence-Blocked"

// maxNoticeLen bounds the notice header so a hostile S1 Reason cannot bloat it.
const maxNoticeLen = 256

// Verdicter is S1: given a normalized request, it returns the enforcement
// verdict. The gateway depends only on this seam, so the engine (or a future
// out-of-process S1) can satisfy it directly.
type Verdicter interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

// Gateway is an http.Handler that guards egress to an AI upstream.
type Gateway struct {
	cfg      config.GatewayConfig
	v        Verdicter
	upstream *url.URL
	client   *http.Client
	target   model.Target
	logger   *logger.Logger
}

// Option customizes a Gateway at construction.
type Option func(*Gateway)

// WithLogger sets the structured logger. It never receives request content.
func WithLogger(l *logger.Logger) Option {
	return func(g *Gateway) {
		if l != nil {
			g.logger = l
		}
	}
}

// WithClient overrides the upstream HTTP client (used in tests).
func WithClient(c *http.Client) Option {
	return func(g *Gateway) {
		if c != nil {
			g.client = c
		}
	}
}

// New builds a Gateway. The upstream client is tuned to bound connection setup
// without a total timeout, so long streaming AI responses are not truncated.
func New(cfg config.GatewayConfig, v Verdicter, opts ...Option) (*Gateway, error) {
	if v == nil {
		return nil, fmt.Errorf("gateway: nil verdicter")
	}
	u, err := url.Parse(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("gateway: bad upstream %q: %w", cfg.Upstream, err)
	}
	target := normalize.DetectTarget(u.Hostname())
	if target == model.TargetUnknown {
		target = model.TargetOpenAI // local model servers speak OpenAI-compatible
	}

	g := &Gateway{
		cfg:      cfg,
		v:        v,
		upstream: u,
		target:   target,
		client:   defaultUpstreamClient(cfg),
		logger:   logger.Nop(),
	}
	for _, o := range opts {
		o(g)
	}
	return g, nil
}

// defaultUpstreamClient bounds dial/TLS/response-header time but sets no overall
// timeout, so streamed responses (SSE) are safe while a hung upstream is not.
func defaultUpstreamClient(cfg config.GatewayConfig) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   cfg.UpstreamDialTimeout(),
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   cfg.UpstreamTLSHandshakeTimeout(),
		ResponseHeaderTimeout: cfg.UpstreamResponseHeaderTimeout(),
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{Transport: tr}
}

// ServeHTTP handles one request, recovering from any panic as a fail-closed 500.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := uuid.NewString()
	defer func() {
		if rec := recover(); rec != nil {
			g.logger.Error("gateway: recovered panic", zap.String("request_id", id))
			// Nothing was forwarded on the panic path: fail closed.
			refuse(w, http.StatusInternalServerError, "internal error")
		}
	}()
	g.serve(w, r, id)
}

// serve is the request pipeline: read (bounded) → normalize → verdict → enforce →
// forward. Every early return is a fail-closed refusal; the upstream is contacted
// only on the ALLOW/WARN/REDACT forward paths.
func (g *Gateway) serve(w http.ResponseWriter, r *http.Request, id string) {
	// 1. Read the body, bounded. MaxBytesReader makes over-limit reads error.
	limited := http.MaxBytesReader(w, r.Body, g.cfg.MaxBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		g.logger.Warn("gateway: body read failed", zap.String("request_id", id))
		refuse(w, http.StatusRequestEntityTooLarge, "request body exceeds limit or is unreadable")
		return
	}

	// 2. Normalize. Known-target parse failure => fail closed.
	ir, err := normalize.Normalize(id, model.SourceLocalGateway, g.target, r.Host, r.URL.Path, body)
	if err != nil {
		g.logger.Warn("gateway: normalize failed", zap.String("request_id", id), zap.String("target", string(g.target)))
		refuse(w, http.StatusBadRequest, "request could not be inspected")
		return
	}

	// 3. Verdict from S1. Transport/engine error => fail closed.
	verdict, err := g.v.Evaluate(r.Context(), ir)
	if err != nil {
		g.logger.Warn("gateway: verdict unavailable", zap.String("request_id", id))
		refuse(w, http.StatusBadGateway, "policy engine unavailable")
		return
	}

	// 4. Enforce the verdict. S0 never decides; it only applies verdict.Action.
	g.logger.Info("gateway: verdict", zap.String("request_id", id), zap.String("target", string(ir.Target)), zap.String("action", string(verdict.Action)))
	switch verdict.Action {
	case model.ActionBlock:
		status, payload := enforce.BlockResponse(ir.Target, verdict.Reason)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(blockedHeader, "1")
		w.WriteHeader(status)
		_, _ = w.Write(payload)

	case model.ActionRedact:
		// A REDACT verdict that carries no spans would forward the body
		// unchanged — i.e. leak whatever S1 meant to remove. Treat it as a
		// malformed decision and fail closed.
		if len(verdict.Redactions) == 0 {
			g.logger.Warn("gateway: redact verdict with no spans", zap.String("request_id", id))
			refuse(w, http.StatusBadGateway, "policy decision was incomplete")
			return
		}
		var buf bytes.Buffer
		if err := enforce.RewriteBody(&buf, ir.Body, verdict.Redactions); err != nil {
			g.logger.Warn("gateway: redaction failed", zap.String("request_id", id))
			refuse(w, http.StatusBadGateway, "redaction failed")
			return
		}
		g.forward(w, r, id, buf.Bytes(), enforce.Notice(verdict))

	case model.ActionWarn:
		g.forward(w, r, id, ir.Body, enforce.Notice(verdict))

	case model.ActionAllow:
		g.forward(w, r, id, ir.Body, "")

	default:
		// Unknown action from S1 => fail closed rather than forward blindly.
		g.logger.Warn("gateway: unknown verdict action", zap.String("request_id", id), zap.String("action", string(verdict.Action)))
		refuse(w, http.StatusBadGateway, "unrecognized policy decision")
	}
}

// forward relays the (possibly rewritten) body to the upstream and streams the
// response back untouched. Hop-by-hop headers are stripped in both directions.
func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, id string, body []byte, notice string) {
	target := *g.upstream
	target.Path = singleJoin(g.upstream.Path, r.URL.Path)
	target.RawQuery = r.URL.RawQuery

	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		g.logger.Warn("gateway: build upstream request failed", zap.String("request_id", id))
		refuse(w, http.StatusBadGateway, "could not build upstream request")
		return
	}
	copyHeaders(out.Header, r.Header)
	stripHopByHop(out.Header)
	out.Header.Del("Content-Length") // body length may have changed (REDACT)
	out.ContentLength = int64(len(body))

	resp, err := g.client.Do(out)
	if err != nil {
		g.logger.Warn("gateway: upstream request failed", zap.String("request_id", id))
		refuse(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()

	dst := w.Header()
	copyHeaders(dst, resp.Header)
	stripHopByHop(dst)
	if notice != "" {
		dst.Set(noticeHeader, sanitizeHeaderValue(notice))
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body) // egress-only: response is not inspected
}

// refuse writes a content-free JSON error. It never echoes request content.
// The body is built with json.Marshal (not fmt %q, which emits Go-syntax escapes
// like \x that are invalid JSON) so it stays valid no matter what msg contains —
// closing the door on a future caller that passes non-literal text.
func refuse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(blockedHeader, "1")
	w.WriteHeader(status)
	body, err := json.Marshal(map[string]any{
		"error": map[string]any{"message": "PromptFence: " + msg},
	})
	if err != nil {
		// Unreachable for a plain string, but never emit invalid JSON.
		body = []byte(`{"error":{"message":"PromptFence: request refused"}}`)
	}
	_, _ = w.Write(body)
}

// copyHeaders appends every value of every src header into dst.
func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// hopByHop are the RFC 7230 §6.1 connection-specific headers a proxy must not
// forward. We also drop any header named in the Connection header.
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

// stripHopByHop removes connection-specific headers a proxy must not relay,
// including any listed in the Connection header, then the fixed hop-by-hop set.
func stripHopByHop(h http.Header) {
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

// sanitizeHeaderValue strips control characters (defeating header injection via a
// hostile S1 Reason) and bounds the length.
func sanitizeHeaderValue(s string) string {
	if len(s) > maxNoticeLen {
		s = s[:maxNoticeLen]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// singleJoin concatenates an upstream base path with the request path.
func singleJoin(a, b string) string {
	switch {
	case a == "" || a == "/":
		return b
	case b == "":
		return a
	default:
		return a + b
	}
}
