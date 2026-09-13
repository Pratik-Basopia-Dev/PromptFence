package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/promptfence/s0/internal/inflight"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/surfaces/mitm/ca"
)

// fakeVerdicter is a transport.Client returning a canned verdict (or error) and
// counting calls, so tests can prove when the pipeline ran.
type fakeVerdicter struct {
	mu      sync.Mutex
	verdict model.Verdict
	err     error
	calls   int
	// perBody lets a single instance serve different verdicts keyed by the
	// presence of a substring in the body (for the concurrency test).
	fn func(ir model.InterceptRequest) (model.Verdict, error)
}

func (f *fakeVerdicter) Evaluate(_ context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(ir)
	}
	return f.verdict, f.err
}

func (f *fakeVerdicter) Close() error { return nil }

func (f *fakeVerdicter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// upstream is a fake TLS provider that echoes the request body and counts hits.
type upstream struct {
	srv  *httptest.Server
	hits int64
	body atomic.Value // last received body ([]byte)
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&u.hits, 1)
		b, _ := io.ReadAll(r.Body)
		u.body.Store(b)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) addr() string    { return u.srv.Listener.Addr().String() }
func (u *upstream) hitCount() int64 { return atomic.LoadInt64(&u.hits) }
func (u *upstream) lastBody() []byte {
	v := u.body.Load()
	if v == nil {
		return nil
	}
	return v.([]byte)
}

// harness wires: CA -> proxy.New -> httptest proxy server, with the proxy's
// upstream dialing redirected to a fake TLS upstream.
//
// MITM upstream-dialing approach (documented):
//   - The client is driven to https://api.openai.com/... so DetectTarget treats
//     it as a provider and the proxy MITM-decrypts using our CA leaf.
//   - The proxy must then forward to the "real" api.openai.com. We redirect that
//     dial to the fake upstream by overriding p.Tr.DialContext to always dial
//     up.addr(), and set p.Tr.TLSClientConfig.InsecureSkipVerify=true so the
//     proxy accepts the upstream's httptest cert (SNI is still api.openai.com).
//   - CONNECT tunnels for NON-provider hosts (OkConnect) are dialed via
//     p.ConnectDial, also redirected to up.addr(), so unknown-host tests never
//     touch the real network.
type harness struct {
	ca       *ca.CA
	up       *upstream
	verd     *fakeVerdicter
	proxySrv *httptest.Server
}

func newHarness(t *testing.T, verd *fakeVerdicter, opts Options) *harness {
	t.Helper()
	caObj, err := ca.Load(t.TempDir())
	if err != nil {
		t.Fatalf("ca.Load: %v", err)
	}
	up := newUpstream(t)

	p, err := New(caObj, verd, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Redirect upstream dialing to the fake upstream.
	p.Tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", up.addr())
	}
	p.Tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test-only: proxy->fake upstream
	// Redirect opaque CONNECT tunnels (unknown hosts) to the fake upstream too.
	p.ConnectDial = func(_, _ string) (net.Conn, error) {
		return net.Dial("tcp", up.addr())
	}

	proxySrv := httptest.NewServer(p)
	t.Cleanup(proxySrv.Close)

	return &harness{ca: caObj, up: up, verd: verd, proxySrv: proxySrv}
}

// client builds an http.Client that routes through the proxy and trusts our CA
// (so it accepts the MITM leaf certs the proxy presents).
func (h *harness) client(t *testing.T) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse("http://" + h.proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(h.ca.RootPEM()) {
		t.Fatal("append CA root to pool")
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

// insecureClient trusts anything (used only for the opaque-tunnel unknown-host
// test where the client speaks TLS straight to the fake upstream cert).
func (h *harness) insecureClient(t *testing.T) *http.Client {
	t.Helper()
	proxyURL, _ := url.Parse("http://" + h.proxySrv.Listener.Addr().String())
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only tunnel
		},
	}
}

const openaiURL = "https://api.openai.com/v1/chat/completions"

func openaiBody(content string) string {
	return `{"model":"gpt-4","messages":[{"role":"user","content":"` + content + `"}]}`
}

func post(t *testing.T, c *http.Client, urlStr, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, urlStr, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	return resp
}

func TestAllowForwardsVerbatim(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionAllow}}
	h := newHarness(t, verd, Options{})
	body := openaiBody("hello world")

	resp := post(t, h.client(t), openaiURL, body)
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if h.up.hitCount() != 1 {
		t.Fatalf("upstream hits = %d, want 1", h.up.hitCount())
	}
	if string(h.up.lastBody()) != body {
		t.Fatalf("upstream body = %q, want verbatim %q", h.up.lastBody(), body)
	}
	if string(got) != body {
		t.Fatalf("client got %q, want echo %q", got, body)
	}
	if resp.Header.Get(noticeHeader) != "" {
		t.Fatalf("ALLOW should carry no notice header")
	}
}

func TestWarnForwardsWithNotice(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionWarn, Reason: "looks risky"}}
	h := newHarness(t, verd, Options{})
	body := openaiBody("hello")

	resp := post(t, h.client(t), openaiURL, body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if h.up.hitCount() != 1 {
		t.Fatalf("upstream hits = %d, want 1", h.up.hitCount())
	}
	if n := resp.Header.Get(noticeHeader); n == "" || !strings.Contains(n, "risky") {
		t.Fatalf("notice header = %q, want it to mention the reason", n)
	}
}

func TestRedactRewritesBody(t *testing.T) {
	const secret = "SECRET123"
	body := openaiBody("my " + secret + " here")
	off := strings.Index(body, secret)
	verd := &fakeVerdicter{verdict: model.Verdict{
		Action:     model.ActionRedact,
		Reason:     "found a secret",
		Redactions: []model.Redaction{{Span: model.Span{Offset: off, Len: len(secret)}}},
	}}
	h := newHarness(t, verd, Options{})

	resp := post(t, h.client(t), openaiURL, body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	up := string(h.up.lastBody())
	if strings.Contains(up, secret) {
		t.Fatalf("upstream body still contains the secret: %q", up)
	}
	if !strings.Contains(up, "[REDACTED]") {
		t.Fatalf("upstream body missing redaction marker: %q", up)
	}
	if resp.Header.Get(noticeHeader) == "" {
		t.Fatalf("REDACT should carry a notice header")
	}
}

func TestBlockNeverForwards(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionBlock, Reason: "nope"}}
	h := newHarness(t, verd, Options{})

	resp := post(t, h.client(t), openaiURL, openaiBody("hi"))
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if resp.Header.Get(blockedHeader) != "1" {
		t.Fatalf("missing %s header", blockedHeader)
	}
	if h.up.hitCount() != 0 {
		t.Fatalf("upstream hit on BLOCK: %d", h.up.hitCount())
	}
}

func TestRedactEmptySpansFailsClosed(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionRedact}} // no spans
	h := newHarness(t, verd, Options{})

	resp := post(t, h.client(t), openaiURL, openaiBody("hi"))
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if h.up.hitCount() != 0 {
		t.Fatalf("upstream hit on incomplete REDACT: %d", h.up.hitCount())
	}
}

func TestUnknownActionFailsClosed(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.Action("bogus")}}
	h := newHarness(t, verd, Options{})

	resp := post(t, h.client(t), openaiURL, openaiBody("hi"))
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if h.up.hitCount() != 0 {
		t.Fatalf("upstream hit on unknown action: %d", h.up.hitCount())
	}
}

func TestOverLimitRefused(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionAllow}}
	h := newHarness(t, verd, Options{MaxBodyBytes: 64})

	big := openaiBody(strings.Repeat("A", 200))
	resp := post(t, h.client(t), openaiURL, big)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	if h.up.hitCount() != 0 {
		t.Fatalf("upstream hit on over-limit: %d", h.up.hitCount())
	}
	if verd.count() != 0 {
		t.Fatalf("verdicter called on over-limit: %d", verd.count())
	}
}

func TestNormalizeErrorRefused(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionAllow}}
	h := newHarness(t, verd, Options{})

	// Missing "messages" array => normalize fails for a known provider.
	resp := post(t, h.client(t), openaiURL, `{"model":"gpt-4"}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if h.up.hitCount() != 0 {
		t.Fatalf("upstream hit on normalize error: %d", h.up.hitCount())
	}
	if verd.count() != 0 {
		t.Fatalf("verdicter called on normalize error: %d", verd.count())
	}
}

func TestEvaluateErrorRefused(t *testing.T) {
	verd := &fakeVerdicter{err: errors.New("s1 down")}
	h := newHarness(t, verd, Options{})

	resp := post(t, h.client(t), openaiURL, openaiBody("hi"))
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if h.up.hitCount() != 0 {
		t.Fatalf("upstream hit on evaluate error: %d", h.up.hitCount())
	}
}

func TestGetPassthroughNotInspected(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionAllow}}
	h := newHarness(t, verd, Options{})

	// GET has no body -> passthrough without inspection, still forwarded.
	req, _ := http.NewRequest(http.MethodGet, openaiURL, nil)
	resp, err := h.client(t).Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if verd.count() != 0 {
		t.Fatalf("verdicter called on bodyless GET: %d", verd.count())
	}
}

func TestUnknownHostNotInspected(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionAllow}}
	h := newHarness(t, verd, Options{})

	// example.com is not a known provider: CONNECT is tunneled opaquely (no
	// MITM), so DoFunc never runs and the verdicter is never called. The tunnel
	// is redirected to the fake upstream; insecureClient trusts its cert.
	resp := post(t, h.insecureClient(t), "https://example.com/v1/chat/completions", openaiBody("secret payload"))
	defer resp.Body.Close()

	if verd.count() != 0 {
		t.Fatalf("verdicter called for non-provider host: %d", verd.count())
	}
	if h.up.hitCount() == 0 {
		t.Fatalf("tunnel did not reach the upstream")
	}
}

func TestConcurrentMixedRequests(t *testing.T) {
	verd := &fakeVerdicter{fn: func(ir model.InterceptRequest) (model.Verdict, error) {
		// Decide by body content to exercise all paths concurrently.
		b := string(ir.Body)
		switch {
		case strings.Contains(b, "block"):
			return model.Verdict{Action: model.ActionBlock, Reason: "no"}, nil
		case strings.Contains(b, "warn"):
			return model.Verdict{Action: model.ActionWarn, Reason: "careful"}, nil
		default:
			return model.Verdict{Action: model.ActionAllow}, nil
		}
	}}
	h := newHarness(t, verd, Options{})
	client := h.client(t)

	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var content string
			switch i % 3 {
			case 0:
				content = "please block me"
			case 1:
				content = "warn me"
			default:
				content = "allow me"
			}
			resp := post(t, client, openaiURL, openaiBody(content))
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}(i)
	}
	wg.Wait()
}

func TestLoggerNeverLeaksSecret(t *testing.T) {
	const secret = "SUPERSECRETTOKEN"
	logPath := t.TempDir() + "/proxy.log"
	cfg := logger.DefaultConfig()
	cfg.FilePath = logPath
	log, err := logger.Init(cfg)
	if err != nil {
		t.Fatalf("logger.Init: %v", err)
	}
	defer log.Sync()

	body := openaiBody("my " + secret + " leaked?")
	off := strings.Index(body, secret)
	verd := &fakeVerdicter{verdict: model.Verdict{
		Action:     model.ActionRedact,
		Reason:     "secret",
		Redactions: []model.Redaction{{Span: model.Span{Offset: off, Len: len(secret)}}},
	}}
	h := newHarness(t, verd, Options{Logger: log})

	resp := post(t, h.client(t), openaiURL, body)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	_ = log.Sync()

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("log leaked the secret")
	}
	if strings.Contains(string(data), "leaked?") {
		t.Fatalf("log leaked raw body content")
	}
}

func TestNewValidatesArgs(t *testing.T) {
	caObj, _ := ca.Load(t.TempDir())
	if _, err := New(nil, &fakeVerdicter{}, Options{}); err == nil {
		t.Fatal("expected error for nil CA")
	}
	if _, err := New(caObj, nil, Options{}); err == nil {
		t.Fatal("expected error for nil verdicter")
	}
}

func TestTrailingDotHostIsInspected(t *testing.T) {
	// An absolute FQDN with a trailing dot (and mixed case) resolves to the same
	// provider server; it must be MITM'd and evaluated, not tunneled uninspected.
	for _, urlStr := range []string{
		"https://api.openai.com./v1/chat/completions",
		"https://API.OpenAI.Com./v1/chat/completions",
	} {
		verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionAllow}}
		h := newHarness(t, verd, Options{})

		resp := post(t, h.client(t), urlStr, openaiBody("hi"))
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		if verd.count() == 0 {
			t.Fatalf("%s: verdicter NOT called; trailing-dot host escaped inspection", urlStr)
		}
		if h.up.hitCount() != 1 {
			t.Fatalf("%s: upstream hits = %d, want 1", urlStr, h.up.hitCount())
		}
	}
}

func TestHostWithoutPortTrailingDot(t *testing.T) {
	cases := map[string]string{
		"api.openai.com.":     "api.openai.com",
		"API.OpenAI.Com.:443": "api.openai.com",
		"api.openai.com...":   "api.openai.com",
		"api.openai.com":      "api.openai.com",
		"example.com.:8443":   "example.com",
	}
	for in, want := range cases {
		if got := hostWithoutPort(in); got != want {
			t.Errorf("hostWithoutPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPanicInPipelineFailsClosed(t *testing.T) {
	verd := &fakeVerdicter{fn: func(model.InterceptRequest) (model.Verdict, error) {
		panic("boom in verdicter")
	}}
	h := newHarness(t, verd, Options{})

	resp := post(t, h.client(t), openaiURL, openaiBody("hi"))
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 on panic", resp.StatusCode)
	}
	if resp.Header.Get(blockedHeader) != "1" {
		t.Fatalf("missing %s header on panic refusal", blockedHeader)
	}
	if h.up.hitCount() != 0 {
		t.Fatalf("upstream hit despite panic: %d", h.up.hitCount())
	}
}

func TestSanitizeHeaderValue(t *testing.T) {
	if got := sanitizeHeaderValue("ab\x00c\x7fd\ne"); got != "abcde" {
		t.Fatalf("sanitize = %q, want abcde", got)
	}
	long := strings.Repeat("x", 400)
	if got := sanitizeHeaderValue(long); len(got) != maxNoticeLen {
		t.Fatalf("sanitize len = %d, want %d", len(got), maxNoticeLen)
	}
}

// --- admission control -------------------------------------------------------

// TestProxyRefusesPastInflightLimit: the MITM surface buffers each inspected
// body in memory, so without admission control resident bytes are bounded only
// by the connection cap (max_conns x max_body_bytes). Past the limit the proxy
// must refuse with 503 and never forward.
func TestProxyRefusesPastInflightLimit(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	verd := &fakeVerdicter{fn: func(model.InterceptRequest) (model.Verdict, error) {
		entered <- struct{}{}
		<-release
		return model.Verdict{Action: model.ActionAllow}, nil
	}}
	h := newHarness(t, verd, Options{Logger: logger.Nop(), Limiter: inflight.New(1)})
	c := h.client(t)

	// Occupy the single slot.
	first := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, openaiURL, strings.NewReader(openaiBody("hi")))
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err == nil {
			first <- resp
		} else {
			close(first)
		}
	}()
	<-entered

	// The second request waits admitWait and is then refused, not buffered.
	resp := post(t, h.client(t), openaiURL, openaiBody("also hi"))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusServiceUnavailable)
	}
	if resp.Header.Get(blockedHeader) != "1" {
		t.Error("a PromptFence refusal must carry the blocked header")
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "in flight") {
		t.Errorf("refusal body = %q, want an in-flight explanation", body)
	}

	close(release)
	if r, ok := <-first; ok {
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Errorf("the admitted request should have completed; got %d", r.StatusCode)
		}
	}
}

// TestProxyReleasesInflightSlot asserts the slot is returned per request so a
// burst does not permanently reduce capacity.
func TestProxyReleasesInflightSlot(t *testing.T) {
	verd := &fakeVerdicter{verdict: model.Verdict{Action: model.ActionAllow}}
	h := newHarness(t, verd, Options{Logger: logger.Nop(), Limiter: inflight.New(1)})
	c := h.client(t)
	for i := 0; i < 5; i++ {
		resp := post(t, c, openaiURL, openaiBody("hi"))
		code := resp.StatusCode
		resp.Body.Close()
		if code != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200 (slot not released?)", i, code)
		}
	}
}

// TestProxyPassthroughNotSubjectToLimit: a request with nothing to inspect never
// buffers a body, so it must not consume an in-flight slot (doing so would let
// bodyless traffic starve inspected traffic).
func TestProxyPassthroughNotSubjectToLimit(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	verd := &fakeVerdicter{fn: func(model.InterceptRequest) (model.Verdict, error) {
		entered <- struct{}{}
		<-release
		return model.Verdict{Action: model.ActionAllow}, nil
	}}
	h := newHarness(t, verd, Options{Logger: logger.Nop(), Limiter: inflight.New(1)})
	c := h.client(t)

	go func() {
		req, _ := http.NewRequest(http.MethodPost, openaiURL, strings.NewReader(openaiBody("hi")))
		req.Header.Set("Content-Type", "application/json")
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	<-entered
	defer close(release)

	// A GET carries no body to inspect: it should sail through the occupied limiter.
	resp, err := h.client(t).Get(openaiURL)
	if err != nil {
		t.Fatalf("GET through the proxy: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		t.Error("an uninspected passthrough consumed an in-flight slot")
	}
}
