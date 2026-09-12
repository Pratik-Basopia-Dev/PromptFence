package checksvc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
)

// recordingClient captures the Source of the last evaluated request so tests
// can assert the surface tag propagated correctly into the pipeline.
type recordingClient struct {
	gotSource model.Source
	verdict   model.Verdict
}

func (c *recordingClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	c.gotSource = ir.Source
	return c.verdict, nil
}

func (c *recordingClient) Close() error { return nil }

const validBody = `{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}`

func postWithSource(t *testing.T, h http.Handler, srcHeader string) *http.Response {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest("POST", srv.URL+"/v1/promptfence/check", strings.NewReader(validBody))
	req.Header.Set("X-PromptFence-Target", "openai")
	if srcHeader != "" {
		req.Header.Set("X-PromptFence-Source", srcHeader)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return resp
}

// TestSourceHeaderPropagates verifies each recognized surface tag reaches the
// transport as ir.Source.
func TestSourceHeaderPropagates(t *testing.T) {
	for _, src := range []model.Source{
		model.SourceBrowser, model.SourceHook, model.SourceMCP,
		model.SourceLocalGateway, model.SourceProxy, model.SourceIDE, model.SourceCLI,
	} {
		t.Run(string(src), func(t *testing.T) {
			client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
			resp := postWithSource(t, New(client, Options{Logger: logger.Nop()}), string(src))
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if client.gotSource != src {
				t.Errorf("ir.Source = %q, want %q", client.gotSource, src)
			}
		})
	}
}

// TestUnknownSourceFailsClosed checks a bogus tag is refused before evaluation.
func TestUnknownSourceFailsClosed(t *testing.T) {
	client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
	resp := postWithSource(t, New(client, Options{Logger: logger.Nop()}), "totally-bogus")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if client.gotSource != "" {
		t.Errorf("unknown source reached transport as %q; must fail closed", client.gotSource)
	}
}

// TestMissingSourceUsesDefault checks the header-less legacy path attributes to
// the configured default (SourceIDE via New's backward-compat default).
func TestMissingSourceUsesDefault(t *testing.T) {
	client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
	resp := postWithSource(t, New(client, Options{Logger: logger.Nop()}), "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if client.gotSource != model.SourceIDE {
		t.Errorf("default source = %q, want %q", client.gotSource, model.SourceIDE)
	}
}

// TestExplicitDefaultSource checks a caller-set DefaultSource overrides the tag
// used for a header-less request.
func TestExplicitDefaultSource(t *testing.T) {
	client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
	h := New(client, Options{Logger: logger.Nop(), DefaultSource: model.SourceHook})
	resp := postWithSource(t, h, "")
	defer resp.Body.Close()
	if client.gotSource != model.SourceHook {
		t.Errorf("default source = %q, want %q", client.gotSource, model.SourceHook)
	}
}

// TestRequireSourceFailsClosed checks that with RequireSource set (the
// multiplexed capture host's mode) a header-less request fails closed (400)
// instead of falling back to the legacy SourceIDE default, and never reaches
// the transport.
func TestRequireSourceFailsClosed(t *testing.T) {
	client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
	h := New(client, Options{Logger: logger.Nop(), RequireSource: true})
	resp := postWithSource(t, h, "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if client.gotSource != "" {
		t.Errorf("header-less request reached transport as %q; must fail closed", client.gotSource)
	}
}

// TestRequireSourceStillAcceptsExplicitTag confirms RequireSource only rejects
// the missing-header case, not a valid explicit tag.
func TestRequireSourceStillAcceptsExplicitTag(t *testing.T) {
	client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
	h := New(client, Options{Logger: logger.Nop(), RequireSource: true})
	resp := postWithSource(t, h, string(model.SourceBrowser))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if client.gotSource != model.SourceBrowser {
		t.Errorf("ir.Source = %q, want browser", client.gotSource)
	}
}

// TestAllowSourceGate verifies the per-surface gate refuses a disabled surface
// (403) while permitting an enabled one, and never evaluates the refused one.
func TestAllowSourceGate(t *testing.T) {
	// Only the browser surface is enabled.
	allow := func(s model.Source) bool { return s == model.SourceBrowser }

	t.Run("enabled surface passes", func(t *testing.T) {
		client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
		h := New(client, Options{Logger: logger.Nop(), AllowSource: allow})
		resp := postWithSource(t, h, string(model.SourceBrowser))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if client.gotSource != model.SourceBrowser {
			t.Errorf("ir.Source = %q, want browser", client.gotSource)
		}
	})

	t.Run("disabled surface refused", func(t *testing.T) {
		client := &recordingClient{verdict: model.Verdict{Action: model.ActionAllow}}
		h := New(client, Options{Logger: logger.Nop(), AllowSource: allow})
		resp := postWithSource(t, h, string(model.SourceMCP))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("status = %d, want 403", resp.StatusCode)
		}
		if client.gotSource != "" {
			t.Errorf("disabled surface reached transport as %q", client.gotSource)
		}
	})
}
