package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
)

// runAtLevel drives one request through a real gateway whose logger writes JSON
// to a file at the given level, and returns the log contents. Going through
// logger.Init (rather than a test core) is deliberate: it exercises the same path
// pfcapture uses, so a regression in level wiring is caught here.
func runAtLevel(t *testing.T, level, body string) string {
	t.Helper()
	up, _ := upstreamSpy(t)
	// Use os.MkdirTemp instead of t.TempDir() — on Windows the logger holds
	// the file handle open and t.TempDir's RemoveAll hits a sharing violation.
	dir, err := os.MkdirTemp("", "pf-gwlog-*")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pf.log")
	log, err := logger.Init(logger.Config{Level: level, FilePath: path})
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(
		config.GatewayConfig{Upstream: up.URL, MaxBodyBytes: 1 << 20},
		engine.NewStub(),
		WithLogger(log),
	)
	if err != nil {
		t.Fatal(err)
	}
	do(t, g, "api.openai.com", body)
	if err := log.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(dir)
	return string(b)
}

// The regression this pins: -log-level debug used to be a no-op because the
// codebase contained no Debug call sites at all, so debug and info produced
// byte-identical output. Anything that removes these records brings that back, and
// it is invisible until an incident.
func TestDebugLevelEmitsDiagnosticRecords(t *testing.T) {
	out := runAtLevel(t, "debug", `{"model":"gpt-4","messages":[{"role":"user","content":"hello"}]}`)

	if !strings.Contains(out, `"level":"debug"`) {
		t.Fatalf("no debug records at debug level; -log-level debug is a no-op again.\n%s", out)
	}
	// The two facts an ALLOW must leave behind: what the parser found (so "it
	// ignored my prompt" is answerable) and what the provider did (so provider
	// latency and relayed 4xx/5xx are separable from S0's own).
	for _, msg := range []string{
		"gateway: normalized",
		"gateway: upstream responded",
	} {
		if !strings.Contains(out, msg) {
			t.Errorf("missing debug record %q\n%s", msg, out)
		}
	}
}

// Volume is a correctness property here, not a preference: a debug level nobody
// can read is a debug level nobody turns on. This pins the cap that the pruning
// pass established, so re-adding a per-stage trace fails loudly rather than
// quietly making an incident harder to diagnose. Raise the bound only alongside a
// record that answers a question the existing ones do not.
func TestDebugVolumePerRequestStaysSmall(t *testing.T) {
	const maxDebugRecords = 4
	out := runAtLevel(t, "debug", `{"model":"gpt-4","messages":[{"role":"user","content":"hello"}]}`)

	// One request drove this log, so every debug record in it belongs to that
	// request. The stub transport is in-process, so none of them come from shm.
	if n := strings.Count(out, `"level":"debug"`); n > maxDebugRecords {
		t.Errorf("one request produced %d debug records, want <= %d.\n%s", n, maxDebugRecords, out)
	}
	// Records deleted for saying nothing a neighbouring record did not already say.
	for _, gone := range []string{
		"gateway: request received",
		"gateway: admitted",
		"gateway: evaluated",
		"gateway: forwarding upstream",
	} {
		if strings.Contains(out, gone) {
			t.Errorf("pruned record %q is back; it duplicates an adjacent record\n%s", gone, out)
		}
	}
}

// Info level must stay quiet: debug records on the request path would otherwise
// multiply log volume on every endpoint in the fleet by default.
func TestInfoLevelEmitsNoDebugRecords(t *testing.T) {
	out := runAtLevel(t, "info", `{"model":"gpt-4","messages":[{"role":"user","content":"hello"}]}`)
	if strings.Contains(out, `"level":"debug"`) {
		t.Fatalf("debug records leaked at info level:\n%s", out)
	}
	// The verdict line is the audit record ("never silent") and must survive.
	if !strings.Contains(out, "gateway: verdict") {
		t.Fatalf("verdict record missing at info level:\n%s", out)
	}
}

// The reason field was added so a BLOCK explains which rule fired instead of
// just reporting "block".
func TestVerdictRecordCarriesReason(t *testing.T) {
	// The stub engine blocks on this marker; the reason is its own fixed string.
	out := runAtLevel(t, "info", `{"model":"gpt-4","messages":[{"role":"user","content":"CONFIDENTIAL plan"}]}`)
	if !strings.Contains(out, `"action":"block"`) {
		t.Fatalf("expected a block verdict:\n%s", out)
	}
	if !strings.Contains(out, "confidential marker") {
		t.Fatalf("verdict record has no reason, so the block is unexplained:\n%s", out)
	}
}

// The DLP invariant is not relaxed at debug level: debug adds counts, sizes and
// durations, never content. This is the check that keeps a future "just log the
// body while debugging" from shipping.
func TestDebugRecordsNeverContainBodyContent(t *testing.T) {
	const secret = "SUPERSECRETCANARY99"
	out := runAtLevel(t, "debug", `{"model":"gpt-4","messages":[{"role":"user","content":"`+secret+`"}]}`)

	if strings.Contains(out, secret) {
		t.Fatalf("prompt content leaked into the log at debug level:\n%s", out)
	}
	// Sanity: the test is only meaningful if debug records were actually written.
	if !strings.Contains(out, `"level":"debug"`) {
		t.Fatal("no debug records were produced; the leak check proved nothing")
	}
}
