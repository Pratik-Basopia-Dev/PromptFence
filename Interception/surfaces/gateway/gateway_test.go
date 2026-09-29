package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/enforce"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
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

func TestRefusalBodyIsValidJSON(t *testing.T) {
	// A fail-closed refusal must emit well-formed JSON with the blocked marker so
	// clients can parse it — regardless of how the refusal message is built.
	up, _ := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, errVerdicter{})
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)

	if rr.Header().Get("X-PromptFence-Blocked") != "1" {
		t.Errorf("missing blocked header")
	}
	var payload struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("refusal body is not valid JSON: %v (%q)", err, rr.Body.Bytes())
	}
	if !strings.HasPrefix(payload.Error.Message, "PromptFence: ") {
		t.Errorf("message = %q, want PromptFence-prefixed", payload.Error.Message)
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

type redactNoSpansVerdicter struct{}

func (redactNoSpansVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionRedact}, nil // REDACT but no spans
}

func TestRedactEmptyRedactionsFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, redactNoSpansVerdicter{})
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"secret stuff"}]}`)
	if rr.Code == http.StatusOK {
		t.Fatalf("redact with no spans should fail closed, got %d", rr.Code)
	}
	if rec.hit {
		t.Error("must not forward when a REDACT verdict carries no spans")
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

func TestBlockSetsBlockedHeader(t *testing.T) {
	up, _ := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, engine.NewStub())
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"CONFIDENTIAL"}]}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rr.Code)
	}
	if rr.Header().Get("X-PromptFence-Blocked") != "1" {
		t.Error("block response should set X-PromptFence-Blocked")
	}
}

type unknownActionVerdicter struct{}

func (unknownActionVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.Action("teleport")}, nil
}

func TestUnknownActionFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, unknownActionVerdicter{})
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
	if rr.Code == http.StatusOK {
		t.Fatalf("unknown action should fail closed, got %d", rr.Code)
	}
	if rec.hit {
		t.Error("unknown action must not reach upstream")
	}
}

type panicVerdicter struct{}

func (panicVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	panic("boom")
}

func TestPanicRecoveryFailsClosed(t *testing.T) {
	up, rec := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, panicVerdicter{})
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rr.Code)
	}
	if rec.hit {
		t.Error("panic must not reach upstream")
	}
}

// headerSpy records the request headers the upstream received.
func headerSpy(t *testing.T) (*httptest.Server, *http.Header) {
	t.Helper()
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func TestHopByHopStripped(t *testing.T) {
	up, got := headerSpy(t)
	g := newGW(t, up.URL, 1<<20, engine.NewStub())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
	req.Host = "api.openai.com"
	req.Header.Set("Connection", "X-Secret")
	req.Header.Set("X-Secret", "leak")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("X-Keep", "keepme")
	rr := httptest.NewRecorder()
	g.ServeHTTP(rr, req)

	if v := got.Get("X-Secret"); v != "" {
		t.Errorf("Connection-listed header leaked to upstream: %q", v)
	}
	if v := got.Get("Keep-Alive"); v != "" {
		t.Errorf("hop-by-hop Keep-Alive leaked to upstream: %q", v)
	}
	if got.Get("X-Keep") != "keepme" {
		t.Error("ordinary header should be forwarded")
	}
}

type injectVerdicter struct{}

func (injectVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionWarn, Reason: "line1\r\nInjected: pwned"}, nil
}

func TestNoticeHeaderSanitized(t *testing.T) {
	up, _ := upstreamSpy(t)
	g := newGW(t, up.URL, 1<<20, injectVerdicter{})
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
	notice := rr.Header().Get("X-PromptFence-Notice")
	if strings.ContainsAny(notice, "\r\n") {
		t.Errorf("notice header contains CR/LF: %q", notice)
	}
	if rr.Header().Get("Injected") != "" {
		t.Error("header injection succeeded via notice Reason")
	}
}

func TestSanitizeHeaderValue(t *testing.T) {
	if got := sanitizeHeaderValue("a\r\nb\tc\x7f"); got != "abc" {
		t.Errorf("sanitize = %q", got)
	}
	long := strings.Repeat("x", maxNoticeLen+50)
	if got := sanitizeHeaderValue(long); len(got) != maxNoticeLen {
		t.Errorf("sanitize length = %d, want %d", len(got), maxNoticeLen)
	}
}

func TestOptions(t *testing.T) {
	up, _ := upstreamSpy(t)
	log := logger.Nop()
	custom := &http.Client{}
	g, err := New(config.GatewayConfig{Upstream: up.URL, MaxBodyBytes: 1 << 20},
		engine.NewStub(), WithLogger(log), WithLogger(nil), WithClient(custom), WithClient(nil))
	if err != nil {
		t.Fatal(err)
	}
	if g.logger != log {
		t.Error("WithLogger(non-nil) should set logger; WithLogger(nil) should be a no-op")
	}
	if g.client != custom {
		t.Error("WithClient(non-nil) should set client; WithClient(nil) should be a no-op")
	}
}

// --- admission control -------------------------------------------------------

// blockingVerdicter parks inside Evaluate until released, so a test can hold a
// request (and therefore an in-flight slot) open.
type blockingVerdicter struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	b.entered <- struct{}{}
	<-b.release
	return model.Verdict{Action: model.ActionAllow}, nil
}

// TestGatewayRefusesPastInflightLimit is the memory bound that matters on a
// low-memory endpoint: max_conns caps sockets, not buffered bytes, so without
// admission control max_conns x max_body_bytes (thousands x 8 MiB) can be
// resident at once. Past the limit the gateway must refuse, not buffer.
func TestGatewayRefusesPastInflightLimit(t *testing.T) {
	up, _ := upstreamSpy(t)
	bv := &blockingVerdicter{entered: make(chan struct{}, 1), release: make(chan struct{})}
	g, err := New(config.GatewayConfig{
		Upstream:     up.URL,
		MaxBodyBytes: 1 << 20,
		MaxInflight:  1,
	}, bv)
	if err != nil {
		t.Fatal(err)
	}

	// Occupy the single slot.
	held := make(chan *httptest.ResponseRecorder, 1)
	go func() { held <- do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`) }()
	<-bv.entered

	// A second request must be refused rather than admitted and buffered. Use a
	// context that is already done so the admission wait does not stall the test.
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
	req.Host = "api.openai.com"
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	rr := httptest.NewRecorder()
	g.ServeHTTP(rr, req.WithContext(ctx))

	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", rr.Code, http.StatusServiceUnavailable)
	}
	if body := rr.Body.String(); !strings.Contains(body, "in flight") {
		t.Errorf("refusal body = %q, want an in-flight explanation", body)
	}

	close(bv.release)
	if first := <-held; first.Code != http.StatusOK {
		t.Errorf("the admitted request should have completed; got %d", first.Code)
	}
}

// TestGatewayReleasesInflightSlot asserts the slot is returned, so a burst does
// not permanently reduce capacity.
func TestGatewayReleasesInflightSlot(t *testing.T) {
	up, _ := upstreamSpy(t)
	g, err := New(config.GatewayConfig{Upstream: up.URL, MaxBodyBytes: 1 << 20, MaxInflight: 1}, engine.NewStub())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
		if rr.Code != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200 (slot not released?)", i, rr.Code)
		}
	}
}

// TestGatewayUnlimitedWhenMaxInflightZero keeps the documented "0 == unlimited"
// contract from silently becoming "0 == refuse everything".
func TestGatewayUnlimitedWhenMaxInflightZero(t *testing.T) {
	up, _ := upstreamSpy(t)
	g, err := New(config.GatewayConfig{Upstream: up.URL, MaxBodyBytes: 1 << 20, MaxInflight: 0}, engine.NewStub())
	if err != nil {
		t.Fatal(err)
	}
	rr := do(t, g, "api.openai.com", `{"messages":[{"role":"user","content":"hi"}]}`)
	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rr.Code)
	}
}

// parkingRecorder parks the handler inside the response stream: the first Write
// blocks until resume is closed, so a test can inspect the process while the
// upstream response is still open — the window a streamed completion holds for
// minutes.
type parkingRecorder struct {
	*httptest.ResponseRecorder
	streaming chan struct{}
	resume    chan struct{}
	once      sync.Once
}

func (p *parkingRecorder) Write(b []byte) (int, error) {
	p.once.Do(func() { close(p.streaming) })
	<-p.resume
	return p.ResponseRecorder.Write(b)
}

// heapAlloc reports live heap after collecting, which is what "the body is still
// resident" means.
func heapAlloc() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// allowVerdicter allows everything without looking at the body.
type allowVerdicter struct{}

func (allowVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionAllow}, nil
}

// TestForwardDoesNotPinBodyForTheResponseStream is I7: the in-flight slot is
// released as soon as the upstream responds, so the admitted body must become
// collectible at the same moment — not when the response finishes draining. A
// *bytes.Reader body fails this (net/http keeps the in-flight request, and its
// body, reachable until the response is consumed), and so does nilling GetBody
// afterwards.
func TestForwardDoesNotPinBodyForTheResponseStream(t *testing.T) {
	const bodyBytes = 2 << 20
	hold := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-hold // keep the response open while the test measures
	}))
	defer up.Close()

	// A plain ALLOW verdicter, not the engine stub: this test measures what the
	// forward path retains, and scanning a 2 MiB span for secrets would dominate it.
	g := newGW(t, up.URL, bodyBytes, allowVerdicter{})

	// One long content string, so the 8 MiB the gateway buffers is one allocation
	// that is easy to see in the heap.
	raw := make([]byte, 0, bodyBytes)
	raw = append(raw, `{"messages":[{"role":"user","content":"`...)
	for len(raw) < bodyBytes-64 {
		raw = append(raw, 'a')
	}
	raw = append(raw, `"}]}`...)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(raw))
	req.Host = "api.openai.com"
	rec := &parkingRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		streaming:        make(chan struct{}),
		resume:           make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.ServeHTTP(rec, req)
	}()

	<-rec.streaming // Do has returned and the response is open
	live := heapAlloc()

	close(rec.resume)
	close(hold)
	<-done
	// Everything this request owned is now unreachable, so the difference is what
	// the open response was holding.
	drained := heapAlloc()
	runtime.KeepAlive(raw)
	runtime.KeepAlive(req)

	held := int64(live) - int64(drained)
	if held > bodyBytes/4 {
		t.Fatalf("an open upstream response pinned %d bytes (body is %d): the admitted body "+
			"outlives its in-flight slot", held, bodyBytes)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

// TestUpstreamBodyRewindReplaysUntilSent pins the replay contract upstreamBody
// owes net/http: GetBody must serve a full copy for a redirect or a retry on a
// connection that took nothing, and those are exactly the cases where the body has
// not been read to EOF yet.
func TestUpstreamBodyRewindReplaysUntilSent(t *testing.T) {
	payload := []byte("0123456789")
	b := &upstreamBody{buf: payload}

	// A partial read (what a retry on a dead keep-alive connection sees) must still
	// replay from the start.
	if _, err := b.Read(make([]byte, 4)); err != nil {
		t.Fatalf("partial read: %v", err)
	}
	if err := b.Close(); err != nil { // net/http closes the body on a failed write
		t.Fatalf("Close: %v", err)
	}
	rc, err := b.rewind()
	if err != nil {
		t.Fatalf("rewind after a partial send: %v", err)
	}
	got, err := io.ReadAll(rc)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("replay = (%q,%v), want the whole body", got, err)
	}

	// Read to EOF: the buffer is released, so a replay now fails rather than
	// silently sending a truncated body.
	if _, err := io.ReadAll(b); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if _, err := b.rewind(); err == nil {
		t.Fatal("rewind after EOF must fail: the buffer is intentionally gone")
	}
}

// TestRedactBodyIsSizedBeforeWriting is I13: the REDACT path sizes its buffer from
// the verdict before the first write, so enforce.RewriteBody's one-write-per-gap
// pass never reallocates. The capacity assertion is on redactBody itself — the
// function the surface calls — so dropping the pre-size fails here rather than
// merely getting slower. The zero-capacity buffer this path used to hand
// RewriteBody is kept as the control, so the assertion cannot become vacuous.
func TestRedactBodyIsSizedBeforeWriting(t *testing.T) {
	const spans = 4096
	var sb strings.Builder
	var rs []model.Redaction
	sb.WriteString(`{"messages":[`)
	for i := 0; i < spans; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"role":"user","content":"`)
		rs = append(rs, model.Redaction{Span: model.Span{Offset: sb.Len(), Len: 40}})
		sb.WriteString(strings.Repeat("x", 40))
		sb.WriteString(`"}`)
	}
	sb.WriteString(`]}`)
	body := []byte(sb.String())

	buf, err := redactBody(body, rs)
	if err != nil {
		t.Fatalf("redactBody: %v", err)
	}
	if want := rewriteBufSize(body, rs); buf.Cap() != want {
		t.Fatalf("redactBody buffer cap = %d for %d written bytes, want exactly %d: "+
			"the buffer was grown during the rewrite", buf.Cap(), buf.Len(), want)
	}

	var zero bytes.Buffer
	if err := enforce.RewriteBody(&zero, body, rs); err != nil {
		t.Fatalf("RewriteBody into a zero-capacity buffer: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), zero.Bytes()) {
		t.Fatal("pre-sizing changed the rewritten body")
	}
	if zero.Cap() == buf.Cap() {
		t.Fatal("the zero-capacity control did not grow, so this test proves nothing")
	}

	sizedAllocs := testing.AllocsPerRun(5, func() {
		if _, err := redactBody(body, rs); err != nil {
			t.Fatalf("redactBody: %v", err)
		}
	})
	growAllocs := testing.AllocsPerRun(5, func() {
		var b bytes.Buffer
		_ = enforce.RewriteBody(&b, body, rs)
	})
	if sizedAllocs >= growAllocs {
		t.Fatalf("pre-sized rewrite made %.0f allocations, growing made %.0f",
			sizedAllocs, growAllocs)
	}
}

// TestRewriteBufSizeSurvivesAHostileVerdict keeps the sizing hint from panicking or
// pre-allocating on a verdict RewriteBody is about to refuse.
func TestRewriteBufSizeSurvivesAHostileVerdict(t *testing.T) {
	body := []byte(`{"a":"bbbb"}`)
	cases := [][]model.Redaction{
		{{Span: model.Span{Offset: 1 << 30, Len: 1 << 30}}},                            // out of bounds
		{{Span: model.Span{Offset: 0, Len: len(body)}}},                                // whole body
		{{Span: model.Span{Offset: 0, Len: 4}}, {Span: model.Span{Offset: 2, Len: 8}}}, // overlapping
		{{Span: model.Span{Offset: 3, Len: 0}}},                                        // zero length: skipped
	}
	for i, rs := range cases {
		if got := rewriteBufSize(body, rs); got < 0 {
			t.Fatalf("case %d: rewriteBufSize = %d, want a non-negative size", i, got)
		}
	}
}
