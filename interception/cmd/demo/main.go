// Command demo walks the entire S0 request path end-to-end, in one process, so a
// reader can watch a request travel: capture -> normalize -> verdict -> enforce ->
// forward. It stands up a fake AI upstream, wires the real gateway in front of it
// with the inprocess transport and the stub engine, then sends four crafted
// requests that each land on a different enforcement action:
//
//	ALLOW   a benign prompt is forwarded unchanged
//	WARN    an "internal" mention is forwarded, with a developer notice
//	REDACT  an API-key-shaped token is rewritten OUT of the body before egress
//	BLOCK   a confidential marker is refused; the upstream is never contacted
//
// It is deliberately self-contained (no config file, no sockets beyond loopback
// httptest) and prints what happened at each stage, including the bytes the
// upstream actually received — the proof that redaction happens on the wire.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/transport"
)

// main runs the demo against stdout and exits non-zero on any wiring failure.
func main() {
	if err := run(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}

// sample is one crafted request and the action it is expected to trigger.
type sample struct {
	name   string // short label
	desc   string // what this case demonstrates
	prompt string // the user message content sent to the model
}

// samples exercise each branch of the stub engine's fixed rule set.
var samples = []sample{
	{"ALLOW", "benign prompt, forwarded untouched", "Summarize the CAP theorem in two sentences."},
	{"WARN", "mentions internal info, forwarded with a notice", "Draft an email about our internal migration plan."},
	{"REDACT", "leaks an API key, rewritten before egress", "Here is my key sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123 for the test."},
	{"BLOCK", "contains a confidential marker, refused", "Please review this CONFIDENTIAL board memo."},
}

// run wires the full pipeline and drives every sample through it, writing a
// human-readable trace of each stage to out.
func run(out io.Writer) error {
	// A fake upstream stands in for the real AI provider. It records the last
	// body it received so we can show what actually left the gateway, then
	// returns a canned success response the gateway streams back untouched.
	var mu sync.Mutex
	var lastReceived []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastReceived = b
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp_demo","object":"chat.completion","choices":[]}`)
	}))
	defer upstream.Close()

	// Gateway config: forward to the fake upstream, listen on loopback. The host
	// is not a known provider, so the gateway treats it as OpenAI-compatible —
	// hence the OpenAI chat body shape below.
	cfg := config.Config{
		Gateway: config.GatewayConfig{
			Listen:       "127.0.0.1:0",
			Upstream:     upstream.URL,
			MaxBodyBytes: 1 << 20, // 1 MiB is plenty for the demo bodies
		},
		Transport: config.TransportConfig{Mode: config.ModeInprocess},
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// The transport seam: inprocess mode returns the stub engine directly, so the
	// gateway calls S1 with no serialization. Swapping Mode to local/remote would
	// put a socket here without changing a line of gateway code.
	verdicter, err := transport.New(cfg, engine.NewStub())
	if err != nil {
		return fmt.Errorf("build transport: %w", err)
	}

	gw, err := gateway.New(cfg.Gateway, verdicter)
	if err != nil {
		return fmt.Errorf("build gateway: %w", err)
	}

	// Front the gateway with a real loopback server and talk to it over HTTP, so
	// the whole ServeHTTP path (read, enforce, forward) actually runs.
	front := httptest.NewServer(gw)
	defer front.Close()

	for _, s := range samples {
		reqBody := openAIChatBody(s.prompt)

		fmt.Fprintf(out, "=== %s — %s ===\n", s.name, s.desc)
		fmt.Fprintf(out, "  sent to gateway : %s\n", reqBody)

		resp, err := http.Post(front.URL+"/v1/chat/completions", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			return fmt.Errorf("%s: post: %w", s.name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		fmt.Fprintf(out, "  gateway status  : %d\n", resp.StatusCode)
		if notice := resp.Header.Get("X-PromptFence-Notice"); notice != "" {
			fmt.Fprintf(out, "  notice header   : %s\n", notice)
		}
		if resp.Header.Get("X-PromptFence-Blocked") == "1" {
			fmt.Fprintf(out, "  blocked         : yes (upstream never contacted)\n")
			fmt.Fprintf(out, "  refusal body    : %s\n", body)
		} else {
			mu.Lock()
			got := append([]byte(nil), lastReceived...)
			mu.Unlock()
			fmt.Fprintf(out, "  upstream saw    : %s\n", got)
		}
		fmt.Fprintln(out)
	}

	fmt.Fprintln(out, "Done. Note the REDACT case: the key never reached the upstream.")
	return nil
}

// openAIChatBody builds a minimal OpenAI chat/completions request carrying prompt
// as the single user message.
func openAIChatBody(prompt string) []byte {
	b, _ := json.Marshal(map[string]any{
		"model": "gpt-4o-mini",
		"messages": []map[string]any{
			{"role": "user", "content": prompt},
		},
	})
	return b
}
