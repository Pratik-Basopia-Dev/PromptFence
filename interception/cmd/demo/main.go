// Command demo walks the entire S0 request path end-to-end, in one process, so a
// reader can watch a request travel: capture -> normalize -> verdict -> enforce ->
// forward. It stands up a fake AI upstream, wires the real gateway in front of it
// with the stub engine, then sends four crafted requests that each land on a
// different enforcement action:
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
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/promptfence/s0/config"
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

	// Temp transport config: shared_memory over a temp arena + control socket.
	dir, err := os.MkdirTemp("", "pf-demo")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	sock := "unix://" + filepath.Join(dir, "ctl.sock")
	arena := filepath.Join(dir, "arena")

	// This demo exercises only the in-process gateway + transport, so it runs no
	// capture surfaces. Disable them explicitly: a hand-built Config skips
	// config.Load's applyDefaults, so their listener addresses would otherwise be
	// empty and fail capture validation.
	off := func() *bool { b := false; return &b }
	cfg := config.Config{
		Gateway: config.GatewayConfig{Listen: "127.0.0.1:0", Upstream: upstream.URL, MaxBodyBytes: 1 << 20},
		Transport: config.TransportConfig{
			Mode: config.ModeSharedMemory,
			SharedMemory: config.SharedMemoryConfig{
				ControlSocket: sock, ArenaPath: arena, Slots: 4, SlotBytes: 1 << 20,
				DialTimeoutMS: 1000, CallTimeoutMS: 2000,
			},
		},
		Capture: config.CaptureConfig{
			IngestListen: "127.0.0.1:0",
			Browser:      config.SurfaceConfig{Enabled: off()},
			Hooks:        config.SurfaceConfig{Enabled: off()},
			MCP:          config.SurfaceConfig{Enabled: off()},
			BaseURL:      config.SurfaceConfig{Enabled: off()},
			MITM:         config.MITMConfig{Enabled: off(), Listen: "127.0.0.1:0"},
		},
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// Spawn the real S1 host as a child process using this same config.
	cfgPath := filepath.Join(dir, "pf.yaml")
	if err := writeDemoConfig(cfgPath, cfg); err != nil {
		return err
	}
	child, err := startS1(cfgPath)
	if err != nil {
		return fmt.Errorf("start s1: %w", err)
	}
	defer stopS1(child)
	if err := waitForSocket(filepath.Join(dir, "ctl.sock"), 5*time.Second); err != nil {
		return fmt.Errorf("s1 did not come up: %w", err)
	}

	verdicter, err := transport.NewClient(cfg.Transport)
	if err != nil {
		return fmt.Errorf("dial s1: %w", err)
	}
	defer verdicter.Close()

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

func startS1(cfgPath string) (*exec.Cmd, error) {
	// `go run ./cmd/s1` keeps the demo build-tool-only (no prebuilt binary needed).
	cmd := exec.Command("go", "run", "github.com/promptfence/s0/cmd/s1", "-config", cfgPath, "-log-level", "error")
	cmd.Stderr = os.Stderr
	// Place `go run` and its compiled child in the same process group so stopS1
	// can reap the grandchild too (platform-specific; see demo_unix.go).
	setProcAttr(cmd)
	// Bound any lingering pipe I/O so the test harness never waits 60s.
	cmd.WaitDelay = 5 * time.Second
	return cmd, cmd.Start()
}

func stopS1(cmd *exec.Cmd) {
	if cmd.Process != nil {
		// Reap both `go run` and the compiled s1 grandchild it spawned
		// (process-group kill on unix; plain kill on windows).
		signalStop(cmd)
		_ = cmd.Wait() // reap; ignore expected "signal: terminated" error
	}
}

func waitForSocket(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("socket %s not found within %s", path, timeout)
}

func writeDemoConfig(path string, c config.Config) error {
	out, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}
