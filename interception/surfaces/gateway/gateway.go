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
	"github.com/promptfence/s0/internal/httpx"
	"github.com/promptfence/s0/internal/inflight"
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

// admitWait bounds how long a request waits for an in-flight slot before the
// gateway refuses it. A short queue absorbs ordinary bursts (a waiting request
// holds only a socket, not a body buffer); past it, refusing beats buffering.
const admitWait = 2 * time.Second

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
	// limiter bounds how many requests hold a buffered body simultaneously. It
	// may be nil (unlimited); *inflight.Limiter handles that case.
	limiter *inflight.Limiter
}

// Option customizes a Gateway at construction.
type Option func(*Gateway)

// WithLimiter makes the gateway share an in-flight limiter with the other
// surfaces, so the memory bound is process-wide rather than per-surface.
func WithLimiter(l *inflight.Limiter) Option {
	return func(g *Gateway) { g.limiter = l }
}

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
		// Bounded by default from config; a host that runs several surfaces
		// replaces this with one shared limiter via WithLimiter.
		limiter: inflight.New(cfg.MaxInflight),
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
	// dbg is checked once: the per-stage debug records below are what make a
	// production incident diagnosable without a reproduction, but their fields
	// (time.Since, len scans) must not be computed when debug is off.
	dbg := g.logger.DebugEnabled()
	var t0 time.Time
	if dbg {
		t0 = time.Now()
		g.logger.Debug("gateway: request received",
			zap.String("request_id", id),
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.Int64("content_length", r.ContentLength),
		)
	}

	// 0. Admission control. Every step below holds a full body buffer in memory,
	// so the number of requests allowed past this point is what bounds RSS —
	// max_conns bounds sockets, not bytes. Refuse (503) rather than buffer beyond
	// the limit; refusing is fail-closed (nothing is forwarded).
	release := g.limiter.Acquire(r.Context(), admitWait)
	if release == nil {
		g.logger.Warn("gateway: refused, too many requests in flight", zap.String("request_id", id))
		refuse(w, http.StatusServiceUnavailable, "too many requests in flight")
		return
	}
	if dbg {
		// A non-trivial wait here is the signal that max_inflight is the
		// bottleneck rather than S1 — the two look identical from the outside.
		g.logger.Debug("gateway: admitted",
			zap.String("request_id", id),
			zap.Duration("admit_wait", time.Since(t0)),
		)
	}
	// Released here for every path that does not reach forward(); forward()
	// releases earlier (as soon as the upstream responds) so a long stream does
	// not hold a slot. Double release is a no-op.
	defer release()

	// 1. Read the body, bounded. Over-limit reads error rather than truncate.
	body, err := httpx.ReadBody(w, r, g.cfg.MaxBodyBytes)
	if err != nil {
		// A 413 and an unreadable socket land here alike; the error class tells
		// them apart without quoting a byte of the body.
		g.logger.Warn("gateway: body read failed",
			zap.String("request_id", id),
			zap.String("error_type", fmt.Sprintf("%T", err)),
			zap.Int64("limit", g.cfg.MaxBodyBytes),
		)
		refuse(w, http.StatusRequestEntityTooLarge, "request body exceeds limit or is unreadable")
		return
	}

	// 2. Normalize. Known-target parse failure => fail closed.
	stage := t0
	if dbg {
		stage = time.Now()
	}
	ir, err := normalize.Normalize(id, model.SourceLocalGateway, g.target, r.Host, r.URL.Path, body)
	if err != nil {
		g.logger.Warn("gateway: normalize failed", zap.String("request_id", id), zap.String("target", string(g.target)))
		refuse(w, http.StatusBadRequest, "request could not be inspected")
		return
	}
	if dbg {
		// Span/attachment counts are how you tell "the parser found nothing" from
		// "the engine decided nothing" — a silent ALLOW looks the same either way.
		g.logger.Debug("gateway: normalized",
			zap.String("request_id", id),
			zap.String("target", string(ir.Target)),
			zap.Int("body_bytes", len(body)),
			zap.Int("prompt_spans", len(ir.PromptSpans)),
			zap.Int("attachments", len(ir.Attachments)),
			zap.Duration("took", time.Since(stage)),
		)
		stage = time.Now()
	}

	// 3. Verdict from S1. Transport/engine error => fail closed.
	verdict, err := g.v.Evaluate(r.Context(), ir)
	if err != nil {
		g.logger.Warn("gateway: verdict unavailable", zap.String("request_id", id), zap.Error(err))
		refuse(w, http.StatusBadGateway, "policy engine unavailable")
		return
	}
	if dbg {
		// Isolates S1 round-trip latency from S0's own work, which is the first
		// question asked when the gateway "feels slow".
		g.logger.Debug("gateway: evaluated",
			zap.String("request_id", id),
			zap.Duration("took", time.Since(stage)),
			zap.Int("redactions", len(verdict.Redactions)),
		)
	}

	// 4. Enforce the verdict. S0 never decides; it only applies verdict.Action.
	// reason is included because an action alone does not say which rule fired,
	// and it is sanitized for the same reason the notice header is: S1 controls it.
	g.logger.Info("gateway: verdict",
		zap.String("request_id", id),
		zap.String("target", string(ir.Target)),
		zap.String("action", string(verdict.Action)),
		zap.String("reason", sanitizeHeaderValue(verdict.Reason)),
	)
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
			// The error names which ceiling or span was rejected (counts/offsets
			// only, never replacement or body bytes) — otherwise a rejected verdict
			// is indistinguishable from a transport failure.
			g.logger.Warn("gateway: redaction failed", zap.String("request_id", id), zap.Error(err))
			refuse(w, http.StatusBadGateway, "redaction failed")
			return
		}
		if dbg {
			// A size delta of zero on a REDACT means the rewrite was a no-op, which
			// should be impossible and is worth seeing.
			g.logger.Debug("gateway: redacted",
				zap.String("request_id", id),
				zap.Int("spans", len(verdict.Redactions)),
				zap.Int("body_bytes_before", len(ir.Body)),
				zap.Int("body_bytes_after", buf.Len()),
			)
		}
		g.forward(w, r, id, buf.Bytes(), enforce.Notice(verdict), release)

	case model.ActionWarn:
		g.forward(w, r, id, ir.Body, enforce.Notice(verdict), release)

	case model.ActionAllow:
		g.forward(w, r, id, ir.Body, "", release)

	default:
		// Unknown action from S1 => fail closed rather than forward blindly.
		g.logger.Warn("gateway: unknown verdict action", zap.String("request_id", id), zap.String("action", string(verdict.Action)))
		refuse(w, http.StatusBadGateway, "unrecognized policy decision")
	}
}

// forward relays the (possibly rewritten) body to the upstream and streams the
// response back untouched. Hop-by-hop headers are stripped in both directions.
// release frees this request's in-flight slot; forward calls it as soon as the
// upstream has responded, because from that point on the body buffer is dead and
// the request may live for minutes (a streamed completion) — holding the slot for
// the whole stream would let a handful of open streams starve admission.
func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, id string, body []byte, notice string, release func()) {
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
	httpx.StripHopByHop(out.Header)
	out.Header.Del("Content-Length") // body length may have changed (REDACT)
	out.ContentLength = int64(len(body))

	dbg := g.logger.DebugEnabled()
	var t0 time.Time
	if dbg {
		t0 = time.Now()
		g.logger.Debug("gateway: forwarding upstream",
			zap.String("request_id", id),
			zap.String("upstream_host", target.Host),
			zap.String("upstream_path", target.Path),
			zap.Int("body_bytes", len(body)),
			zap.Bool("notice", notice != ""),
		)
	}

	resp, err := g.client.Do(out)
	// The request body is no longer referenced by anything we own once Do returns,
	// so the in-flight slot goes back now rather than after the (possibly long)
	// response stream drains.
	release()
	if err != nil {
		g.logger.Warn("gateway: upstream request failed", zap.String("request_id", id), zap.Error(err))
		refuse(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()
	if dbg {
		// Separates "upstream was slow" from "PromptFence was slow", and surfaces
		// upstream 4xx/5xx that are otherwise relayed silently.
		g.logger.Debug("gateway: upstream responded",
			zap.String("request_id", id),
			zap.Int("status", resp.StatusCode),
			zap.Duration("took", time.Since(t0)),
		)
	}

	dst := w.Header()
	copyHeaders(dst, resp.Header)
	httpx.StripHopByHop(dst)
	if notice != "" {
		dst.Set(noticeHeader, sanitizeHeaderValue(notice))
	}
	w.WriteHeader(resp.StatusCode)
	streamBody(w, resp.Body) // egress-only: response is not inspected
}

// streamBody relays the upstream response to the client, flushing after each
// chunk. A plain io.Copy is not enough for SSE: net/http buffers up to 2 KiB
// before it starts chunking, so the small per-token events that make up a
// streamed completion arrive at the client in clumps (or not at all until the
// stream ends), which looks like PromptFence broke streaming. Flushing per read
// preserves the upstream's own event boundaries.
func streamBody(w http.ResponseWriter, body io.Reader) {
	flusher := http.NewResponseController(w)
	buf := make([]byte, 32*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			// ErrNotSupported on a ResponseWriter that cannot flush is fine: the
			// copy is still correct, just not incremental.
			_ = flusher.Flush()
		}
		if err != nil {
			return // io.EOF or a read error: nothing more to relay either way
		}
	}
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
