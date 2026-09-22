package checksvc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/promptfence/s0/internal/inflight"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
)

// fakeClient is a test double for transport.Client that returns canned verdicts.
type fakeClient struct {
	verdict model.Verdict
	err     error
}

func (f *fakeClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	if f.err != nil {
		return model.Verdict{}, f.err
	}
	return f.verdict, nil
}

func (f *fakeClient) Close() error { return nil }

// response is the JSON shape returned by the checksvc endpoint.
type response struct {
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	Notice     string `json:"notice"`
	Redactions []struct {
		Offset int `json:"offset"`
		Len    int `json:"len"`
	} `json:"redactions"`
}

func TestCheckService_Actions(t *testing.T) {
	tests := []struct {
		name           string
		verdict        model.Verdict
		wantStatus     int
		wantAction     string
		wantRedactions int
	}{
		{
			name: "allow",
			verdict: model.Verdict{
				Action: model.ActionAllow,
				Reason: "looks good",
			},
			wantStatus: http.StatusOK,
			wantAction: "allow",
		},
		{
			name: "warn",
			verdict: model.Verdict{
				Action: model.ActionWarn,
				Reason: "potential PII",
			},
			wantStatus: http.StatusOK,
			wantAction: "warn",
		},
		{
			name: "redact",
			verdict: model.Verdict{
				Action: model.ActionRedact,
				Reason: "found secrets",
				Redactions: []model.Redaction{
					{Span: model.Span{Offset: 10, Len: 5}},
					{Span: model.Span{Offset: 20, Len: 8}},
				},
			},
			wantStatus:     http.StatusOK,
			wantAction:     "redact",
			wantRedactions: 2,
		},
		{
			name: "block",
			verdict: model.Verdict{
				Action: model.ActionBlock,
				Reason: "policy violation",
			},
			wantStatus: http.StatusForbidden,
			wantAction: "block",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeClient{verdict: tt.verdict}
			handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
			srv := httptest.NewServer(handler)
			defer srv.Close()

			body := `{"model":"gpt-4","messages":[{"role":"user","content":"test"}]}`
			req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
			req.Header.Set("X-PromptFence-Target", "openai")

			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}

			var result response
			if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
				t.Fatalf("decode failed: %v", err)
			}

			if result.Action != tt.wantAction {
				t.Errorf("action = %q, want %q", result.Action, tt.wantAction)
			}

			if len(result.Redactions) != tt.wantRedactions {
				t.Errorf("redactions count = %d, want %d", len(result.Redactions), tt.wantRedactions)
			}

			if tt.verdict.Action == model.ActionRedact && len(result.Redactions) > 0 {
				for i, red := range result.Redactions {
					if red.Offset != tt.verdict.Redactions[i].Span.Offset {
						t.Errorf("redaction[%d].offset = %d, want %d", i, red.Offset, tt.verdict.Redactions[i].Span.Offset)
					}
					if red.Len != tt.verdict.Redactions[i].Span.Len {
						t.Errorf("redaction[%d].len = %d, want %d", i, red.Len, tt.verdict.Redactions[i].Span.Len)
					}
				}
			}
		})
	}
}

func TestCheckService_MalformedJSON(t *testing.T) {
	client := &fakeClient{verdict: model.Verdict{Action: model.ActionAllow}}
	handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Send invalid JSON
	req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader("{invalid json"))
	req.Header.Set("X-PromptFence-Target", "openai")

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	// Should fail-closed with 400
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}

	var result response
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	if result.Action != "block" {
		t.Errorf("action = %q, want %q", result.Action, "block")
	}
}

func TestCheckService_OverLimit(t *testing.T) {
	client := &fakeClient{verdict: model.Verdict{Action: model.ActionAllow}}
	handler := New(client, Options{
		MaxBodyBytes:  100, // very small limit
		Logger:        logger.Nop(),
		DefaultSource: model.SourceBrowser,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Send body larger than limit
	largeBody := strings.Repeat("x", 200)
	req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(largeBody))
	req.Header.Set("X-PromptFence-Target", "openai")

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}

	var result response
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	if result.Action != "block" {
		t.Errorf("action = %q, want %q", result.Action, "block")
	}
}

func TestCheckService_WrongMethod(t *testing.T) {
	client := &fakeClient{verdict: model.Verdict{Action: model.ActionAllow}}
	handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	methods := []string{"GET", "PUT", "DELETE", "PATCH"}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			req, _ := http.NewRequest(method, srv.URL+"/v1/promptfence/check", nil)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusMethodNotAllowed)
			}
		})
	}
}

func TestCheckService_WrongPath(t *testing.T) {
	client := &fakeClient{verdict: model.Verdict{Action: model.ActionAllow}}
	handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	paths := []string{"/", "/v1/promptfence", "/v1/promptfence/check/extra", "/wrong"}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader("{}"))
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
			}
		})
	}
}

func TestCheckService_EvaluateError(t *testing.T) {
	client := &fakeClient{err: io.EOF} // simulate transport error
	handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"test"}]}`
	req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
	req.Header.Set("X-PromptFence-Target", "openai")

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}

	var result response
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	if result.Action != "block" {
		t.Errorf("action = %q, want %q", result.Action, "block")
	}
}

// panicClient panics inside Evaluate to exercise the handler's recover.
type panicClient struct{}

func (panicClient) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	panic("boom in evaluate")
}
func (panicClient) Close() error { return nil }

func TestCheckService_PanicFailsClosed(t *testing.T) {
	const sentinel = "SECRET_PROMPT_CONTENT_PANIC"
	handler := New(panicClient{}, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"` + sentinel + `"}]}`
	req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
	req.Header.Set("X-PromptFence-Target", "openai")

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusInternalServerError)
	}
	raw, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(raw), sentinel) {
		t.Fatalf("panic response leaked prompt content")
	}
	var result response
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if result.Action != "block" {
		t.Errorf("action = %q, want %q", result.Action, "block")
	}
}

func TestCheckService_NoPromptLeak(t *testing.T) {
	const sentinel = "SECRET_PROMPT_CONTENT_12345"

	client := &fakeClient{verdict: model.Verdict{
		Action: model.ActionBlock,
		Reason: "blocked",
	}}
	handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"` + sentinel + `"}]}`
	req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
	req.Header.Set("X-PromptFence-Target", "openai")

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if bytes.Contains(respBody, []byte(sentinel)) {
		t.Errorf("response body contains sentinel prompt text: %q", sentinel)
	}
}

func TestCheckService_TargetHeader(t *testing.T) {
	tests := []struct {
		name         string
		targetHeader string
		hostHeader   string
		wantTarget   model.Target
	}{
		{
			name:         "openai",
			targetHeader: "openai",
			wantTarget:   model.TargetOpenAI,
		},
		{
			name:         "anthropic",
			targetHeader: "anthropic",
			wantTarget:   model.TargetAnthropic,
		},
		{
			name:       "unknown without host",
			wantTarget: model.TargetUnknown,
		},
		{
			name:       "unknown with host",
			hostHeader: "api.openai.com",
			wantTarget: model.TargetOpenAI, // detected from host
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Use a capturing fake client
			capturer := &capturingClient{verdict: model.Verdict{Action: model.ActionAllow}}

			handler := New(capturer, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
			srv := httptest.NewServer(handler)
			defer srv.Close()

			body := `{"model":"gpt-4","messages":[{"role":"user","content":"test"}]}`
			req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
			if tt.targetHeader != "" {
				req.Header.Set("X-PromptFence-Target", tt.targetHeader)
			}
			if tt.hostHeader != "" {
				req.Header.Set("X-PromptFence-Host", tt.hostHeader)
			}

			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			resp.Body.Close()

			if capturer.lastIR.Target != tt.wantTarget {
				t.Errorf("target = %q, want %q", capturer.lastIR.Target, tt.wantTarget)
			}
		})
	}
}

// capturingClient captures the last InterceptRequest.
type capturingClient struct {
	verdict model.Verdict
	err     error
	lastIR  model.InterceptRequest
}

func (c *capturingClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	c.lastIR = ir
	if c.err != nil {
		return model.Verdict{}, c.err
	}
	return c.verdict, nil
}

func (c *capturingClient) Close() error { return nil }

func TestCheckService_Concurrent(t *testing.T) {
	client := &fakeClient{verdict: model.Verdict{Action: model.ActionAllow}}
	handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	const concurrency = 50
	var wg sync.WaitGroup
	wg.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			body := `{"model":"gpt-4","messages":[{"role":"user","content":"test"}]}`
			req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
			req.Header.Set("X-PromptFence-Target", "openai")

			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Errorf("request failed: %v", err)
				return
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
		}()
	}

	wg.Wait()
}

func TestCheckService_DefaultMaxBodyBytes(t *testing.T) {
	client := &fakeClient{verdict: model.Verdict{Action: model.ActionAllow}}
	handler := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceBrowser}) // no MaxBodyBytes set
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Default should be 8 MiB, so a body just under that should work
	body := `{"model":"gpt-4","messages":[{"role":"user","content":"` + strings.Repeat("x", 1000) + `"}]}`
	req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
	req.Header.Set("X-PromptFence-Target", "openai")

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

// --- admission control -------------------------------------------------------

// blockingClient parks inside Evaluate until released, holding an in-flight slot.
type blockingClient struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingClient) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	b.entered <- struct{}{}
	<-b.release
	return model.Verdict{Action: model.ActionAllow}, nil
}

func (b *blockingClient) Close() error { return nil }

// TestChecksvcRefusesPastInflightLimit: the cert-free surfaces buffer the whole
// body in memory before evaluating, so without admission control the resident
// bytes are bounded only by the connection cap. Past the limit the service must
// refuse (fail closed, i.e. a BLOCK verdict) rather than admit and allocate.
func TestChecksvcRefusesPastInflightLimit(t *testing.T) {
	bc := &blockingClient{entered: make(chan struct{}, 1), release: make(chan struct{})}
	handler := New(bc, Options{
		Logger:        logger.Nop(),
		DefaultSource: model.SourceBrowser,
		Limiter:       inflight.New(1),
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"test"}]}`
	newReq := func(ctx context.Context) *http.Request {
		req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
		req.Header.Set("X-PromptFence-Target", "openai")
		return req
	}

	// Occupy the single slot.
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := srv.Client().Do(newReq(context.Background()))
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-bc.entered

	// The second request should be refused after admitWait rather than queued
	// indefinitely or admitted.
	resp, err := srv.Client().Do(newReq(context.Background()))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusServiceUnavailable)
	}
	var result response
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	// Fail closed: the caller must be told to block, never to allow.
	if result.Action != "block" {
		t.Errorf("action = %q, want block on refusal", result.Action)
	}

	close(bc.release)
	<-done
}

// TestChecksvcReleasesInflightSlot asserts capacity is restored after each
// request, so a burst does not permanently wedge the endpoint.
func TestChecksvcReleasesInflightSlot(t *testing.T) {
	client := &fakeClient{verdict: model.Verdict{Action: model.ActionAllow}}
	handler := New(client, Options{
		Logger:        logger.Nop(),
		DefaultSource: model.SourceBrowser,
		Limiter:       inflight.New(1),
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	for i := 0; i < 5; i++ {
		body := `{"model":"gpt-4","messages":[{"role":"user","content":"test"}]}`
		req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(body))
		req.Header.Set("X-PromptFence-Target", "openai")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200 (slot not released?)", i, resp.StatusCode)
		}
	}
}
