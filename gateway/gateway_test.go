package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/model"
)

// upstreamSpy records whether it was hit and what body it received.
func upstreamSpy(t *testing.T) (*httptest.Server, *struct {
	hit  bool
	body string
}) {
	t.Helper()
	rec := &struct {
		hit  bool
		body string
	}{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.hit = true
		b, _ := io.ReadAll(r.Body)
		rec.body = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func newGW(t *testing.T, upstream string, maxBody int64, v Verdicterish) *Gateway {
	t.Helper()
	g, err := New(config.GatewayConfig{Upstream: upstream, MaxBodyBytes: maxBody}, v)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// Verdicterish matches transport.Verdicter without importing it in the test alias.
type Verdicterish interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

type errVerdicter struct{}

func (errVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{}, errors.New("engine down")
}

func do(t *testing.T, g *Gateway, host, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Host = host
	rr := httptest.NewRecorder()
	g.ServeHTTP(rr, req)
	return rr
}

func TestAllowForwardsIdentical(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, engine.NewStub())
	body := `{"messages":[{"role":"user","content":"hello"}]}`
	rr := do(t, g, "api.openai.com", body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	if !rec.hit || rec.body != body {
		t.Errorf("upstream body = %q, want identical", rec.body)
	}
}

func TestRedactForwardsRewritten(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, engine.NewStub())
	body := `{"messages":[{"role":"user","content":"key sk-ABCDEFGHIJKLMNOPQRSTUV"}]}`
	rr := do(t, g, "api.openai.com", body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	if strings.Contains(rec.body, "sk-ABCDEFGHIJKLMNOPQRSTUV") {
		t.Errorf("secret leaked to upstream: %q", rec.body)
	}
	if !strings.Contains(rec.body, "REDACTED") {
		t.Errorf("expected redaction marker in %q", rec.body)
	}
	if rr.Header().Get("X-PromptFence-Notice") == "" {
		t.Error("expected notice header on redact")
	}
}

func TestBlockDoesNotForward(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, engine.NewStub())
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"CONFIDENTIAL data"}]}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}
	if rec.hit {
		t.Error("upstream must NOT be contacted on BLOCK")
	}
}

func TestOversizedFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 16, engine.NewStub()) // tiny cap
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"way too large for the cap"}]}`)
	if rr.Code == http.StatusOK {
		t.Fatalf("oversized request should not succeed, got %d", rr.Code)
	}
	if rec.hit {
		t.Error("oversized request must not reach upstream")
	}
}

func TestEngineErrorFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, errVerdicter{})
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
	if rr.Code == http.StatusOK {
		t.Fatalf("engine error should fail closed, got %d", rr.Code)
	}
	if rec.hit {
		t.Error("engine error must not reach upstream")
	}
}

func TestUnparseableKnownTargetFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, engine.NewStub())
	rr := do(t, g, "api.openai.com", `{"not":"a messages array"}`)
	if rr.Code == http.StatusOK {
		t.Fatalf("unparseable known-target body should fail closed, got %d", rr.Code)
	}
	if rec.hit {
		t.Error("unparseable body must not reach upstream")
	}
}

type redactBadSpanVerdicter struct{}

func (redactBadSpanVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{
		Action:     model.ActionRedact,
		Redactions: []model.Redaction{{Span: model.Span{Offset: 1 << 30, Len: 8}}},
	}, nil
}

func TestRedactInvalidSpanFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, redactBadSpanVerdicter{})
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
	if rr.Code == http.StatusOK {
		t.Fatalf("invalid redaction span should fail closed, got %d", rr.Code)
	}
	if rec.hit {
		t.Error("upstream must not be contacted when redaction fails")
	}
}

func TestNewNilVerdicter(t *testing.T) {
	if _, err := New(config.GatewayConfig{Upstream: "http://x"}, nil); err == nil {
		t.Fatal("expected error for nil verdicter")
	}
}

func TestNewBadUpstream(t *testing.T) {
	if _, err := New(config.GatewayConfig{Upstream: "://nope"}, engine.NewStub()); err == nil {
		t.Fatal("expected error for unparseable upstream URL")
	}
}

type warnVerdicter struct{}

func (warnVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionWarn, Reason: "heads up"}, nil
}

func TestWarnForwardsWithNotice(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, warnVerdicter{})
	body := `{"messages":[{"role":"user","content":"hi"}]}`
	rr := do(t, g, "api.openai.com", body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	if !rec.hit || rec.body != body {
		t.Errorf("WARN should forward body unchanged, got %q", rec.body)
	}
	if rr.Header().Get("X-PromptFence-Notice") == "" {
		t.Error("WARN should set notice header")
	}
}

func TestUpstreamDownFailsClosed(t *testing.T) {
	g := newGW(t, "http://127.0.0.1:1", 1<<20, engine.NewStub()) // nothing listening on :1
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rr.Code)
	}
}

func TestInvalidMethodFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, engine.NewStub())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
	req.Method = "BAD METHOD" // space -> http.NewRequestWithContext fails
	req.Host = "api.openai.com"
	rr := httptest.NewRecorder()
	g.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rr.Code)
	}
	if rec.hit {
		t.Error("must not reach upstream when request build fails")
	}
}

func TestSingleJoin(t *testing.T) {
	cases := []struct{ a, b, want string }{
		{"", "/x", "/x"},
		{"/", "/x", "/x"},
		{"/v1", "", "/v1"},
		{"/v1", "/chat", "/v1/chat"},
	}
	for _, c := range cases {
		if got := singleJoin(c.a, c.b); got != c.want {
			t.Errorf("singleJoin(%q,%q) = %q, want %q", c.a, c.b, got, c.want)
		}
	}
}
