// Package checksvc exposes a verdict-only HTTP service for IDE clients. It
// normalizes provider-shaped request bodies, evaluates them via the S0→S1
// transport, and returns the verdict as JSON. It never forwards to providers.
package checksvc

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/promptfence/s0/enforce"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

// Options configures the checksvc HTTP handler.
type Options struct {
	MaxBodyBytes int64           // max request body size; default 8 MiB
	Logger       *logger.Logger  // logger; defaults to logger.Nop()
}

// handler implements http.Handler for the checksvc endpoint.
type handler struct {
	client       transport.Client
	maxBodyBytes int64
	log          *logger.Logger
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
		client:       v,
		maxBodyBytes: opts.MaxBodyBytes,
		log:          opts.Logger,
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

	// Defense-in-depth (parity with gateway.ServeHTTP): a panic anywhere in the
	// pipeline must fail closed with a block response, never leak. Log an
	// error-class only (no body/prompt/secret).
	defer func() {
		if rec := recover(); rec != nil {
			h.log.Error("panic in check handler",
				zap.String("id", id),
				zap.String("panic_type", fmt.Sprintf("%T", rec)),
			)
			h.respondBlock(w, http.StatusInternalServerError, model.TargetUnknown, "internal error")
		}
	}()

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

	// Read body with size limit
	r.Body = http.MaxBytesReader(w, r.Body, h.maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		// Over-limit or read error
		h.log.Warn("body read failed",
			zap.String("id", id),
			zap.String("target", string(target)),
			zap.Error(err),
		)
		h.respondBlock(w, http.StatusRequestEntityTooLarge, target, "request body too large")
		return
	}

	bodySize := len(body)

	// Normalize
	ir, err := normalize.Normalize(id, model.SourceIDE, target, host, "/v1/promptfence/check", body)
	if err != nil {
		h.log.Warn("normalize failed",
			zap.String("id", id),
			zap.String("target", string(target)),
			zap.Int("size", bodySize),
			zap.Error(err),
		)
		h.respondBlock(w, http.StatusBadRequest, target, "invalid request body")
		return
	}

	// Evaluate
	verdict, err := h.client.Evaluate(r.Context(), ir)
	if err != nil {
		h.log.Error("evaluate failed",
			zap.String("id", id),
			zap.String("target", string(ir.Target)),
			zap.Int("size", bodySize),
			zap.Error(err),
		)
		h.respondBlock(w, http.StatusBadGateway, ir.Target, "evaluation service unavailable")
		return
	}

	duration := time.Since(start)
	h.log.Info("check completed",
		zap.String("id", id),
		zap.String("target", string(ir.Target)),
		zap.String("action", string(verdict.Action)),
		zap.Int("size", bodySize),
		zap.Duration("duration", duration),
	)

	// Map verdict to JSON response
	h.respondVerdict(w, ir.Target, verdict)
}

// respondBlock returns a fail-closed block response.
func (h *handler) respondBlock(w http.ResponseWriter, status int, target model.Target, reason string) {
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
func (h *handler) respondVerdict(w http.ResponseWriter, target model.Target, v model.Verdict) {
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
