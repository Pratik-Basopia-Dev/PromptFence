// Package proxy wires an elazarl/goproxy MITM forward proxy to the S0 verdict
// pipeline. It decrypts TLS only for known provider hosts, runs the same
// read -> normalize -> evaluate -> enforce steps the gateway performs, and
// forwards to the real upstream on ALLOW/WARN/REDACT.
//
// Invariants (identical to the gateway):
//   - Fail-closed: every error path refuses and never forwards.
//   - Egress-only: the upstream response streams back untouched.
//   - Leak-free: logs and refusal bodies never contain prompt/secret/body content.
//   - Privacy: only known provider hosts are MITM-decrypted; all other CONNECTs
//     are tunneled as opaque TCP (no decryption of unrelated TLS).
package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/elazarl/goproxy"
	"github.com/google/uuid"
	"github.com/promptfence/s0/enforce"
	"github.com/promptfence/s0/internal/httpx"
	"github.com/promptfence/s0/internal/inflight"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
	"github.com/promptfence/s0/surfaces/mitm/ca"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

const (
	// noticeHeader carries the developer-facing WARN/REDACT message.
	noticeHeader = "X-PromptFence-Notice"
	// blockedHeader marks any PromptFence-originated refusal.
	blockedHeader = "X-PromptFence-Blocked"
	// maxNoticeLen bounds the notice header so a hostile S1 Reason cannot bloat it.
	maxNoticeLen = 256
	// defaultMaxBodyBytes mirrors the gateway/config default (8 MiB).
	defaultMaxBodyBytes = 8 << 20
	// admitWait bounds how long a request waits for an in-flight slot before the
	// proxy refuses it (gateway parity).
	admitWait = 2 * time.Second
)

// gateway-mirrored upstream timeout defaults (config.defaultUp*).
const (
	defaultDialTimeout           = 5 * time.Second
	defaultResponseHeaderTimeout = 30 * time.Second
	defaultTLSHandshakeTimeout   = 10 * time.Second
)

// Options customizes the proxy. Zero values select safe defaults.
type Options struct {
	MaxBodyBytes                  int64
	Logger                        *logger.Logger
	UpstreamDialTimeout           time.Duration
	UpstreamResponseHeaderTimeout time.Duration
	UpstreamTLSHandshakeTimeout   time.Duration

	// Limiter bounds how many requests may hold a buffered body at once. It is
	// normally the host's process-wide limiter, shared with the other surfaces.
	// nil means unlimited.
	Limiter *inflight.Limiter
}

// New builds a goproxy MITM server bound to the S0 verdict pipeline. c mints
// per-host leaf certs; v (a transport.Client) supplies verdicts. New owns
// neither lifecycle.
func New(c *ca.CA, v transport.Client, opts Options) (*goproxy.ProxyHttpServer, error) {
	if c == nil {
		return nil, fmt.Errorf("proxy: nil CA")
	}
	if v == nil {
		return nil, fmt.Errorf("proxy: nil verdicter")
	}

	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	log := opts.Logger
	if log == nil {
		log = logger.Nop()
	}
	dialTimeout := opts.UpstreamDialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	respHeaderTimeout := opts.UpstreamResponseHeaderTimeout
	if respHeaderTimeout <= 0 {
		respHeaderTimeout = defaultResponseHeaderTimeout
	}
	tlsTimeout := opts.UpstreamTLSHandshakeTimeout
	if tlsTimeout <= 0 {
		tlsTimeout = defaultTLSHandshakeTimeout
	}
	limiter := opts.Limiter // may be nil (unlimited); *inflight.Limiter handles it

	p := goproxy.NewProxyHttpServer()
	p.Verbose = false

	// Upstream transport: bounded connection setup, no overall timeout so long
	// streaming (SSE) responses are not truncated. Proxy=nil (we ARE the proxy);
	// ForceAttemptHTTP2=false keeps request bodies replayable/simple.
	p.Tr = &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: respHeaderTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		ForceAttemptHTTP2:     false,
	}

	// tlsFor pre-mints a leaf for the CONNECT host so the MITM TLS handshake with
	// the client presents a cert our CA signs.
	tlsFor := func(host string, _ *goproxy.ProxyCtx) (*tls.Config, error) {
		leaf, err := c.LeafFor(hostWithoutPort(host))
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			Certificates: []tls.Certificate{*leaf},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}

	// CONNECT: MITM only known provider hosts; tunnel everything else opaquely.
	p.OnRequest().HandleConnectFunc(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		h := hostWithoutPort(host)
		if normalize.DetectTarget(h) != model.TargetUnknown {
			// Deliberately unlogged: an MITM'd request goes on to emit a verdict
			// record of its own, which proves interception happened and says more.
			return &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: tlsFor}, host
		}
		// Debug-only, and the single most useful record this surface emits: "my app
		// is not being inspected" is almost always a host that failed
		// DetectTarget, and a tunneled host produces no other output at all. It is a
		// destination hostname, not request content — see the DLP note in
		// internal/logger.
		log.Debug("proxy: CONNECT tunneled uninspected", zap.String("host", h))
		return goproxy.OkConnect, host
	})

	// Request pipeline for decrypted (MITM'd) requests.
	p.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (outReq *http.Request, resp *http.Response) {
		// Defense-in-depth (parity with gateway.ServeHTTP): a panic anywhere in
		// the verdict pipeline must fail closed, never forward. Log an error-class
		// only (no body/prompt/secret).
		defer func() {
			if rec := recover(); rec != nil {
				log.Error("proxy: panic in request pipeline", zap.String("panic_type", fmt.Sprintf("%T", rec)))
				outReq, resp = req, refuse(req, http.StatusBadGateway, "internal error")
			}
		}()

		start := time.Now()
		dbg := log.DebugEnabled()
		host := hostWithoutPort(req.URL.Hostname())
		target := normalize.DetectTarget(host)

		// Strip connection-specific (hop-by-hop) headers from every request we
		// forward, matching the gateway. goproxy's transport does not do this, so
		// without it a client's Connection/Proxy-*/TE headers would leak to the
		// provider. Done before the passthrough return so uninspected forwards are
		// covered too.
		httpx.StripHopByHop(req.Header)

		// Passthrough anything we cannot/should not inspect: unknown provider,
		// or a request that carries no body. Read nothing.
		if target == model.TargetUnknown || req.Body == nil || !methodHasBody(req.Method) {
			// Only the surprising case is logged: a host we decrypted *because* we
			// recognized it, then skipped anyway. An unknown target here is routine
			// and already covered once per connection by the CONNECT record above, so
			// logging it again would add a line per request and no information.
			if dbg && target != model.TargetUnknown {
				log.Debug("proxy: known host not inspected",
					zap.String("host", host),
					zap.String("method", req.Method),
					zap.Bool("has_body", req.Body != nil),
				)
			}
			return req, nil
		}

		id := uuid.NewString()

		// Admission control before the body read: this is what bounds memory to
		// max_inflight x max_body_bytes instead of max_conns x max_body_bytes.
		// The slot is held only for read+normalize+evaluate+rewrite (the window
		// where this surface owns a full copy of the body); goproxy's own
		// round-trip happens after DoFunc returns, which is why the body we hand
		// back releases itself once written (see upstreamBody) — otherwise the slot
		// would be free while the bytes were still resident for the whole response.
		release := limiter.Acquire(req.Context(), admitWait)
		if release == nil {
			log.Warn("proxy: refused, too many requests in flight", zap.String("request_id", id), zap.String("host", host))
			return req, refuse(req, http.StatusServiceUnavailable, "too many requests in flight")
		}
		defer release()
		// Only a slow admission is worth a record (see the same check in the gateway
		// and checksvc surfaces; all three share one process-wide limiter).
		if wait := time.Since(start); wait > inflight.SlowWait {
			log.Debug("proxy: slow admission",
				zap.String("request_id", id),
				zap.String("host", host),
				zap.Duration("admit_wait", wait),
				zap.Int("max_inflight", limiter.Cap()),
			)
		}

		// Read the body bounded. Reading one byte past the cap is how over-limit is
		// detected without trusting Content-Length.
		body, err := httpx.ReadBodyLimited(req.Body, req.ContentLength, maxBody)
		_ = req.Body.Close()
		if errors.Is(err, httpx.ErrBodyTooLarge) {
			log.Warn("proxy: body exceeds limit", zap.String("request_id", id), zap.String("host", host), zap.Int64("limit", maxBody))
			return req, refuse(req, http.StatusRequestEntityTooLarge, "request body exceeds limit")
		}
		if err != nil {
			log.Warn("proxy: body read failed", zap.String("request_id", id), zap.String("host", host))
			return req, refuse(req, http.StatusBadGateway, "request body unreadable")
		}
		// Restore the body for the forward path (verdict may leave it unchanged).
		// upstreamBody rather than a bytes.Reader, because goproxy's round trip runs
		// after DoFunc has returned and released the slot: the buffer has to stop
		// being reachable by itself. See upstreamBody.
		req.Body = &upstreamBody{buf: body}

		ir, err := normalize.Normalize(id, model.SourceProxy, target, req.Host, req.URL.Path, body)
		if err != nil {
			log.Warn("proxy: normalize failed", zap.String("request_id", id), zap.String("target", string(target)), zap.String("host", host))
			return req, refuse(req, http.StatusBadRequest, "request could not be inspected")
		}
		if dbg {
			// prompt_spans: 0 on a non-empty body is the parser failing to recognize
			// the shape, which is otherwise indistinguishable from a clean ALLOW.
			log.Debug("proxy: normalized",
				zap.String("request_id", id),
				zap.String("path", req.URL.Path),
				zap.Int("body_bytes", len(body)),
				zap.Int("prompt_spans", len(ir.PromptSpans)),
				zap.Int("attachments", len(ir.Attachments)),
			)
		}

		// S1 latency comes from the transport's own record; the verdict line below
		// carries this surface's total duration.
		verdict, err := v.Evaluate(req.Context(), ir)
		if err != nil {
			log.Warn("proxy: verdict unavailable", zap.String("request_id", id), zap.String("host", host), zap.Error(err))
			return req, refuse(req, http.StatusBadGateway, "policy engine unavailable")
		}

		log.Info("proxy: verdict",
			zap.String("request_id", id),
			zap.String("target", string(ir.Target)),
			zap.String("action", string(verdict.Action)),
			zap.String("reason", sanitizeHeaderValue(verdict.Reason)),
			zap.String("host", host),
			zap.Int("size", len(body)),
			zap.Duration("duration", time.Since(start)),
		)

		switch verdict.Action {
		case model.ActionBlock:
			status, payload := enforce.BlockResponse(ir.Target, verdict.Reason)
			resp := goproxy.NewResponse(req, "application/json", status, string(payload))
			resp.Header.Set(blockedHeader, "1")
			return req, resp

		case model.ActionRedact:
			// A REDACT verdict with no spans would forward the body unchanged —
			// leaking whatever S1 meant to remove. Treat it as malformed.
			if len(verdict.Redactions) == 0 {
				log.Warn("proxy: redact verdict with no spans", zap.String("request_id", id))
				return req, refuse(req, http.StatusBadGateway, "policy decision was incomplete")
			}
			buf, err := redactBody(body, verdict.Redactions)
			if err != nil {
				// The enforce errors carry counts and span offsets only, never
				// replacement or body bytes, so they are safe to log verbatim.
				log.Warn("proxy: redaction failed", zap.String("request_id", id), zap.Error(err))
				return req, refuse(req, http.StatusBadGateway, "redaction failed")
			}
			rewritten := buf.Bytes()
			if dbg {
				log.Debug("proxy: redacted",
					zap.String("request_id", id),
					zap.Int("spans", len(verdict.Redactions)),
					zap.Int("body_bytes_before", len(body)),
					zap.Int("body_bytes_after", len(rewritten)),
				)
			}
			req.Body = &upstreamBody{buf: rewritten}
			req.ContentLength = int64(len(rewritten))
			// net/http derives the Content-Length header from ContentLength;
			// deleting any stale header avoids CL/TE ambiguity (gateway idiom).
			req.Header.Del("Content-Length")
			ctx.UserData = enforce.Notice(verdict)
			return req, nil

		case model.ActionWarn:
			ctx.UserData = enforce.Notice(verdict)
			return req, nil

		case model.ActionAllow:
			return req, nil

		default:
			log.Warn("proxy: unknown verdict action", zap.String("request_id", id), zap.String("action", string(verdict.Action)))
			return req, refuse(req, http.StatusBadGateway, "unrecognized policy decision")
		}
	})

	// Response pipeline: attach the sanitized notice for WARN/REDACT.
	p.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil {
			return resp
		}
		// Strip hop-by-hop headers from the upstream response too (gateway parity)
		// so they are not relayed back to the client.
		httpx.StripHopByHop(resp.Header)
		if notice, ok := ctx.UserData.(string); ok && notice != "" {
			resp.Header.Set(noticeHeader, sanitizeHeaderValue(notice))
		}
		return resp
	})

	return p, nil
}

// upstreamBody is the buffered request body handed back to goproxy. It reads like
// a *bytes.Reader with one difference that decides whether the in-flight limiter
// means anything here: it drops its reference to the buffer as soon as the
// transport has read the last byte.
//
// The slot is released when DoFunc returns, but goproxy's round trip happens
// afterwards and net/http keeps the in-flight request — and through it the body —
// reachable until the response body has been fully relayed to the client. For a
// streamed completion that is minutes. MEASURED on the gateway, which has the same
// shape: 8 MiB body, response held open, heap fell by 8200 KiB only when the
// response was released; with the buffer dropped at EOF, 8 KiB. Without this the
// real bound is (open upstream streams) x max_body_bytes rather than
// max_inflight x max_body_bytes.
//
// No GetBody is set, matching what a server request arrives with, so the transport's
// replay behaviour is unchanged by this type.
type upstreamBody struct {
	buf []byte
	off int
}

func (b *upstreamBody) Read(p []byte) (int, error) {
	if b.off >= len(b.buf) {
		b.buf = nil // fully sent: stop pinning it for the life of the response
		return 0, io.EOF
	}
	n := copy(p, b.buf[b.off:])
	b.off += n
	return n, nil
}

// Close deliberately does not drop the buffer: goproxy closes the request body on
// its own error paths too, and a body that was never sent is still needed if the
// transport writes it.
func (b *upstreamBody) Close() error { return nil }

// redactMarkerLen is the length of enforce's default redaction marker
// ("[REDACTED]"). It only sizes a buffer, so if enforce ever changes the marker
// this costs one reallocation, not correctness.
const redactMarkerLen = len("[REDACTED]")

// redactBody applies the verdict's redactions to body, into a buffer sized for the
// result before the first write. RewriteBody writes once per gap, so handing it a
// zero-capacity bytes.Buffer meant ~14 doublings and roughly twice the body
// memmoved for a verdict carrying thousands of spans.
func redactBody(body []byte, redactions []model.Redaction) (*bytes.Buffer, error) {
	buf := bytes.NewBuffer(make([]byte, 0, rewriteBufSize(body, redactions)))
	if err := enforce.RewriteBody(buf, body, redactions); err != nil {
		return nil, err
	}
	return buf, nil
}

// rewriteBufSize is the size the redacted body will need: the original bytes, less
// each replaced span, plus what replaces it. It mirrors RewriteBody's own arithmetic
// (a zero-length span is skipped there, so it contributes nothing here either), and
// is exact for every verdict RewriteBody accepts — except one it also accepts and
// S1 does not produce: a replacement needing JSON escaping, where a control
// character becomes six bytes and the buffer takes one reallocation after all.
//
// The verdict is untrusted, so spans that are out of bounds (which RewriteBody
// refuses a moment later) are left out of the subtraction and the result is floored
// at zero rather than trusted to be sane.
func rewriteBufSize(body []byte, redactions []model.Redaction) int {
	size := len(body)
	for i := range redactions {
		span := redactions[i].Span
		if span.Len <= 0 {
			continue
		}
		if span.Offset >= 0 && span.End() <= len(body) {
			size -= span.Len
		}
		if n := len(redactions[i].Replacement); n > 0 {
			size += n
		} else {
			size += redactMarkerLen
		}
	}
	if size < 0 {
		return 0
	}
	return size
}

// refuse builds a content-free JSON error response. It never echoes request
// content and always marks the refusal with X-PromptFence-Blocked.
func refuse(req *http.Request, status int, msg string) *http.Response {
	body, err := json.Marshal(map[string]any{
		"error": map[string]any{"message": "PromptFence: " + msg},
	})
	if err != nil {
		body = []byte(`{"error":{"message":"PromptFence: request refused"}}`)
	}
	resp := goproxy.NewResponse(req, "application/json", status, string(body))
	resp.Header.Set(blockedHeader, "1")
	return resp
}

// hostWithoutPort strips a trailing :port if present, lowercases the host, and
// strips any trailing dot(s). A trailing dot marks a fully-qualified domain name
// (e.g. "api.openai.com.") that resolves to the same server as the dotless form,
// so it must not escape provider detection and get tunneled uninspected.
func hostWithoutPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	return strings.TrimRight(host, ".")
}

// methodHasBody reports whether the HTTP method semantically carries a request
// body worth inspecting. Bodyless methods pass through without a read.
func methodHasBody(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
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
