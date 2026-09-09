// Package gateway is the loopback capture path (parent design §4.1). It reads an
// AI request, normalizes it, asks the transport for a Verdict, enforces the
// verdict on the wire, and forwards to the real upstream. Fail-closed throughout.
package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/enforce"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/normalize"
)

// Verdicter is the subset of transport.Verdicter the gateway needs.
type Verdicter interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

type Gateway struct {
	cfg      config.GatewayConfig
	v        Verdicter
	upstream *url.URL
	client   *http.Client
	target   model.Target
}

func New(cfg config.GatewayConfig, v Verdicter) (*Gateway, error) {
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
	return &Gateway{cfg: cfg, v: v, upstream: u, client: &http.Client{}, target: target}, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Read the body, bounded. MaxBytesReader makes over-limit reads error.
	limited := http.MaxBytesReader(w, r.Body, g.cfg.MaxBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		refuse(w, http.StatusRequestEntityTooLarge, "request body exceeds limit or is unreadable")
		return
	}

	// 2. Normalize. Known-target parse failure => fail closed.
	ir, err := normalize.Normalize(uuid.NewString(), model.SourceLocalGateway, g.target, r.Host, r.URL.Path, body)
	if err != nil {
		refuse(w, http.StatusBadRequest, "request could not be inspected: "+err.Error())
		return
	}

	// 3. Verdict. Transport/engine error => fail closed.
	verdict, err := g.v.Evaluate(r.Context(), ir)
	if err != nil {
		refuse(w, http.StatusBadGateway, "policy engine unavailable")
		return
	}

	// 4. Enforce.
	switch verdict.Action {
	case model.ActionBlock:
		status, payload := enforce.BlockResponse(ir.Target, verdict.Reason)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(payload)
		return

	case model.ActionRedact:
		var buf bytes.Buffer
		if err := enforce.RewriteBody(&buf, ir.Body, verdict.Redactions); err != nil {
			refuse(w, http.StatusBadGateway, "redaction failed")
			return
		}
		g.forward(w, r, buf.Bytes(), enforce.Notice(verdict))

	case model.ActionWarn:
		g.forward(w, r, ir.Body, enforce.Notice(verdict))

	default: // ActionAllow
		g.forward(w, r, ir.Body, "")
	}
}

// forward relays the (possibly rewritten) body to the upstream and streams the
// response back untouched. A non-empty notice is surfaced as a response header.
func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, body []byte, notice string) {
	target := *g.upstream
	target.Path = singleJoin(g.upstream.Path, r.URL.Path)
	target.RawQuery = r.URL.RawQuery

	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		refuse(w, http.StatusBadGateway, "could not build upstream request")
		return
	}
	copyHeaders(out.Header, r.Header)
	out.Header.Del("Content-Length") // body length may have changed (REDACT)
	out.ContentLength = int64(len(body))

	resp, err := g.client.Do(out)
	if err != nil {
		refuse(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	if notice != "" {
		w.Header().Set("X-PromptFence-Notice", notice)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func refuse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-PromptFence-Blocked", "1")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":{"message":%q}}`, "PromptFence: "+msg)
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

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
