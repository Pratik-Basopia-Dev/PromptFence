// Package checksvc exposes a verdict-only HTTP service: the shared, cert-free
// ingest endpoint for the capture surfaces that enforce client-side — the
// browser extension and the MCP redirect. It normalizes provider-shaped request
// bodies, evaluates them via the S0→S1 transport, and returns the verdict as
// JSON. It never forwards to providers.
//
// Each request self-identifies its surface with the X-PromptFence-Source header
// (see model.SourceFromString). The host gates surfaces via Options.AllowSource,
// so a request tagged for a disabled surface is refused before evaluation. An
// unknown tag always fails closed; a missing tag fails closed too, unless the
// host configures an explicit DefaultSource to attribute header-less requests
// to a specific surface.
package checksvc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/promptfence/s0/enforce"
	"github.com/promptfence/s0/internal/httpx"
	"github.com/promptfence/s0/internal/inflight"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

// Options configures the checksvc HTTP handler.
type Options struct {
	MaxBodyBytes int64          // max request body size; default 8 MiB
	Logger       *logger.Logger // logger; defaults to logger.Nop()

	// DefaultSource is the surface tag used when a request omits the
	// X-PromptFence-Source header. Zero value means "no default": a request
	// with no source header then fails closed (the secure default). Hosts that
	// want to attribute header-less requests to a specific surface set it
	// explicitly.
	DefaultSource model.Source

	// AllowSource gates which surfaces may post. It is called with the resolved
	// Source; returning false refuses the request (fail-closed) before it is
	// evaluated. A nil AllowSource allows every recognized source, so a
	// standalone checksvc keeps working without per-surface config.
	AllowSource func(model.Source) bool

	// Limiter bounds how many posted bodies may be buffered at once. It is
	// normally the host's process-wide limiter, shared with the in-path surfaces.
	// nil means unlimited (test/standalone default).
	Limiter *inflight.Limiter
}

// admitWait bounds how long a request waits for an in-flight slot. The cert-free
// clients (browser extension, MCP wrapper) time out at ~3 s and fail closed on
// their side, so waiting longer than this only converts our 503 into their
// timeout — same enforcement outcome, worse latency.
const admitWait = 2 * time.Second

// handler implements http.Handler for the checksvc endpoint.
type handler struct {
	client        transport.Client
	maxBodyBytes  int64
	log           *logger.Logger
	defaultSource model.Source
	allowSource   func(model.Source) bool
	limiter       *inflight.Limiter
}

// New returns an http.Handler that serves POST /v1/promptfence/check. It
// normalizes the posted body, evaluates it via v, and returns the verdict as
// JSON. All errors fail closed (return a block verdict).
func New(v transport.Client, opts Options) http.Handler {
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 8 << 20 // 8 MiB default
	}
	if opts.Logger == nil {
		opts.Logger = logger.Nop()
	}
	return &handler{
		client:        v,
		maxBodyBytes:  opts.MaxBodyBytes,
		log:           opts.Logger,
		defaultSource: opts.DefaultSource,
		allowSource:   opts.AllowSource,
		limiter:       opts.Limiter,
	}
}

// ServeHTTP routes requests to the check endpoint.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only POST /v1/promptfence/check is allowed
	if r.URL.Path != "/v1/promptfence/check" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	h.handleCheck(w, r)
}

// handleCheck processes a check request.
func (h *handler) handleCheck(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := uuid.New().String()
	// Checked once; the per-stage records below must not cost anything when debug
	// is off (this handler is on the browser/MCP hot path).
	dbg := h.log.DebugEnabled()

	// Defense-in-depth (parity with gateway.ServeHTTP): a panic anywhere in the
	// pipeline must fail closed with a block response, never leak. Log an
	// error-class only (no body/prompt/secret).
	defer func() {
		if rec := recover(); rec != nil {
			h.log.Error("panic in check handler",
				zap.String("id", id),
				zap.String("panic_type", fmt.Sprintf("%T", rec)),
			)
			h.respondBlock(w, http.StatusInternalServerError, "internal error")
		}
	}()

	// Resolve the capture surface. An explicit tag must be recognized; a missing
	// tag falls back to the configured default, if any. Both an unknown tag and
	// a missing tag with no default fail closed — we never evaluate a request we
	// cannot attribute to a surface.
	src, ok := h.resolveSource(r.Header.Get("X-PromptFence-Source"))
	if !ok {
		// The offending tag goes on the warn itself rather than a debug record
		// beside it: it is the whole content of the diagnosis ("which client is
		// misconfigured?"), and needing to restart at debug level to see it would
		// make a one-line fix into a support round trip. It is a surface tag the
		// client chose (browser|mcp|local_gateway|proxy), not request content.
		h.log.Warn("rejected request with unrecognized source",
			zap.String("id", id),
			zap.String("header", sanitizeLogValue(r.Header.Get("X-PromptFence-Source"))),
		)
		h.respondBlock(w, http.StatusBadRequest, "unknown capture source")
		return
	}
	// Per-surface gate: refuse a surface the host has disabled.
	if h.allowSource != nil && !h.allowSource(src) {
		h.log.Warn("rejected request from disabled surface",
			zap.String("id", id),
			zap.String("source", string(src)),
		)
		h.respondBlock(w, http.StatusForbidden, "capture source disabled")
		return
	}

	// Parse target from header
	targetStr := r.Header.Get("X-PromptFence-Target")
	var target model.Target
	switch targetStr {
	case "openai":
		target = model.TargetOpenAI
	case "anthropic":
		target = model.TargetAnthropic
	default:
		target = model.TargetUnknown
	}

	// Optional host header for target detection
	host := r.Header.Get("X-PromptFence-Host")

	// Admission control: everything below buffers a whole body, so this is the
	// gate that bounds memory (max_inflight x max_body_bytes). Refusing is
	// fail-closed — the client surfaces a block.
	release := h.limiter.Acquire(r.Context(), admitWait)
	if release == nil {
		h.log.Warn("refused, too many requests in flight",
			zap.String("id", id),
			zap.String("source", string(src)),
		)
		h.respondBlock(w, http.StatusServiceUnavailable, "too many requests in flight")
		return
	}
	defer release()
	// Only a slow admission is worth a record; the fast path is the norm and says
	// nothing. See the same check in the gateway and proxy surfaces — they contend
	// for this one process-wide limiter, so the record has to exist in all three.
	if wait := time.Since(start); wait > inflight.SlowWait {
		h.log.Debug("slow admission",
			zap.String("id", id),
			zap.String("source", string(src)),
			zap.Duration("admit_wait", wait),
			zap.Int("max_inflight", h.limiter.Cap()),
		)
	}

	// Read body with size limit
	body, err := httpx.ReadBody(w, r, h.maxBodyBytes)
	if err != nil {
		// Over-limit or read error. DLP: the error is not logged — a read error
		// from a JSON parse layer can quote the offending input, and this log is
		// the one place body-derived text must never reach.
		h.log.Warn("body read failed",
			zap.String("id", id),
			zap.String("target", string(target)),
		)
		h.respondBlock(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}

	bodySize := len(body)

	// Normalize
	ir, err := normalize.Normalize(id, src, target, host, "/v1/promptfence/check", body)
	if err != nil {
		h.log.Warn("normalize failed",
			zap.String("id", id),
			zap.String("target", string(target)),
			zap.Int("size", bodySize),
			zap.Error(err),
		)
		h.respondBlock(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if dbg {
		// Zero prompt_spans with a non-zero size means the parser did not
		// recognize the shape — the usual cause of "PromptFence ignored my data".
		h.log.Debug("normalized",
			zap.String("id", id),
			zap.String("target", string(ir.Target)),
			zap.Int("size", bodySize),
			zap.Int("prompt_spans", len(ir.PromptSpans)),
			zap.Int("attachments", len(ir.Attachments)),
		)
	}

	// Evaluate. S1 latency is reported by the transport, not here: the "check
	// completed" record below already carries this handler's total duration, and
	// timing the same call at both layers just doubles the log for one number.
	verdict, err := h.client.Evaluate(r.Context(), ir)
	if err != nil {
		h.log.Error("evaluate failed",
			zap.String("id", id),
			zap.String("target", string(ir.Target)),
			zap.Int("size", bodySize),
			zap.Error(err),
		)
		h.respondBlock(w, http.StatusBadGateway, "evaluation service unavailable")
		return
	}

	duration := time.Since(start)
	h.log.Info("check completed",
		zap.String("id", id),
		zap.String("source", string(src)),
		zap.String("target", string(ir.Target)),
		zap.String("action", string(verdict.Action)),
		zap.String("reason", sanitizeLogValue(verdict.Reason)),
		zap.Int("size", bodySize),
		zap.Duration("duration", duration),
	)

	// Map verdict to JSON response
	h.respondVerdict(w, verdict)
}

// maxLogValueLen bounds an untrusted short string echoed into a log record: a
// client-supplied surface tag, or an S1-supplied verdict reason.
const maxLogValueLen = 256

// sanitizeLogValue makes an untrusted short string safe to log: control
// characters would let a hostile client or S1 forge log lines (a newline plus a
// fake JSON record), and an unbounded value would bloat the log. Used only for
// tags and reasons, never for body-derived text.
func sanitizeLogValue(s string) string {
	if len(s) > maxLogValueLen {
		s = s[:maxLogValueLen]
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

// resolveSource maps the X-PromptFence-Source header to a Source. An empty
// header uses the configured default (ok=false if none is set); a non-empty
// header must be a recognized surface tag.
func (h *handler) resolveSource(header string) (model.Source, bool) {
	if header == "" {
		if h.defaultSource == "" {
			return "", false
		}
		return h.defaultSource, true
	}
	return model.SourceFromString(header)
}

// respondBlock returns a fail-closed block response.
func (h *handler) respondBlock(w http.ResponseWriter, status int, reason string) {
	resp := verdictResponse{
		Action: "block",
		Reason: reason,
		Notice: "",
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(resp)
}

// respondVerdict maps a Verdict to an HTTP response.
func (h *handler) respondVerdict(w http.ResponseWriter, v model.Verdict) {
	resp := verdictResponse{
		Action: string(v.Action),
		Reason: v.Reason,
		Notice: enforce.Notice(v),
	}

	// Map redactions to response format (spans only, no replacement content)
	for _, r := range v.Redactions {
		resp.Redactions = append(resp.Redactions, redactionSpan{
			Offset: r.Span.Offset,
			Len:    r.Span.Len,
		})
	}

	// Status code: 200 for allow/warn/redact, 403 for block
	status := http.StatusOK
	if v.Action == model.ActionBlock {
		status = http.StatusForbidden
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		h.log.Error("failed to encode response",
			zap.String("action", string(v.Action)),
			zap.Error(err),
		)
	}
}

// verdictResponse is the JSON response shape.
type verdictResponse struct {
	Action     string          `json:"action"`
	Reason     string          `json:"reason"`
	Notice     string          `json:"notice"`
	Redactions []redactionSpan `json:"redactions"`
}

// redactionSpan is a single redaction span in the response.
type redactionSpan struct {
	Offset int `json:"offset"`
	Len    int `json:"len"`
}
