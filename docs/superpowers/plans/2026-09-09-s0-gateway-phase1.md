# S0 Gateway — Phase 1 (Runnable Local E2E) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the S0 pure core runnable — a loopback HTTP gateway that captures an AI request, normalizes it, gets a verdict from an in-process stub engine, and enforces ALLOW/WARN/REDACT/BLOCK on the wire.

**Architecture:** New I/O-shell packages wrap the untouched pure core (`model`, `normalize`, `enforce`, `attach`). A config-driven `transport.Verdicter` interface hides where S1 lives; Phase 1 backs it with an in-process stub engine. The gateway reverse-proxies to a real upstream, applying the verdict. `cmd/promptfence` wires it together.

**Tech Stack:** Go 1.25, `gopkg.in/yaml.v3` (config), stdlib `net/http` (gateway), existing `github.com/buger/jsonparser`.

## Global Constraints

- Module path: `github.com/promptfence/s0` — all packages are subdirs of it.
- Go version floor: `go 1.25` (per go.mod).
- S0 **never classifies data**; the engine returns the `model.Verdict`, the gateway only enforces it.
- **Fail-closed:** any failure to obtain/apply a verdict → refuse, never forward.
- The gateway binds **loopback only** (config `listen`, default `127.0.0.1:8787`).
- Egress-only: upstream responses stream back **untouched**.
- Transport is config-selectable `local | grpc`; `grpc` returns an explicit "not implemented in this build" error (Phase 3 wires it).
- Platform-independent: no OS-specific code in Phase 1.
- Deferred to later phases (do NOT build now): protobuf/`proto`, real shared-memory, real gRPC, CA/MITM, CLI/IDE hooks.

---

## File Structure

- `config/config.go` — `Config` structs, `Load(path)`, `Validate()`, defaults.
- `config/config_test.go` — load/validate/default tests.
- `engine/stub.go` — throwaway stub S1: `Stub.Evaluate` → `model.Verdict` from fixed rules.
- `engine/stub_test.go` — one test per rule/action.
- `transport/transport.go` — `Verdicter` interface + `New(cfg, local)` factory.
- `transport/transport_test.go` — factory picks local; grpc → not-implemented; unknown → error.
- `gateway/gateway.go` — `Gateway` HTTP handler: capture → normalize → Evaluate → enforce → forward/refuse.
- `gateway/gateway_test.go` — httptest integration for every verdict + fail-closed paths.
- `cmd/promptfence/main.go` — entrypoint: load config → build engine/transport/gateway → listen.
- `promptfence.example.yaml` — sample config committed at repo root.

---

## Task 1: Config package

**Files:**
- Create: `config/config.go`
- Test: `config/config_test.go`
- Modify: `go.mod`, `go.sum` (add yaml dep)

**Interfaces:**
- Produces:
  - `type Config struct { Gateway GatewayConfig; Transport TransportConfig }`
  - `type GatewayConfig struct { Listen string; Upstream string; MaxBodyBytes int64 }`
  - `type TransportConfig struct { Mode string; Local LocalConfig; GRPC GRPCConfig }`
  - `type LocalConfig struct { Endpoint string; ShmMaxBytes int64 }`
  - `type GRPCConfig struct { Endpoint string; TLS bool; AuthTokenEnv string; TimeoutMS int; KeepaliveMS int; MaxRecvBytes int64; Retry RetryConfig; Compression string }`
  - `type RetryConfig struct { MaxAttempts int; BackoffMS int }`
  - `func Load(path string) (Config, error)`
  - `func (c Config) Validate() error`
  - Constants: `ModeLocal = "local"`, `ModeGRPC = "grpc"`

- [ ] **Step 1: Add the YAML dependency**

Run:
```bash
go get gopkg.in/yaml.v3@v3.0.1
```
Expected: `go.mod` gains `gopkg.in/yaml.v3 v3.0.1` and `go.sum` is updated.

- [ ] **Step 2: Write the failing test**

Create `config/config_test.go`:
```go
package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "promptfence.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValidLocal(t *testing.T) {
	p := writeTemp(t, `
gateway:
  listen: "127.0.0.1:9000"
  upstream: "http://127.0.0.1:11434"
  max_body_bytes: 1048576
transport:
  mode: "local"
`)
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.Listen != "127.0.0.1:9000" {
		t.Errorf("listen = %q", c.Gateway.Listen)
	}
	if c.Gateway.MaxBodyBytes != 1048576 {
		t.Errorf("max_body_bytes = %d", c.Gateway.MaxBodyBytes)
	}
	if c.Transport.Mode != ModeLocal {
		t.Errorf("mode = %q", c.Transport.Mode)
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	p := writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "local"
`)
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Gateway.Listen != "127.0.0.1:8787" {
		t.Errorf("default listen = %q", c.Gateway.Listen)
	}
	if c.Gateway.MaxBodyBytes != 8<<20 {
		t.Errorf("default max_body_bytes = %d", c.Gateway.MaxBodyBytes)
	}
}

func TestValidateRejectsUnknownMode(t *testing.T) {
	p := writeTemp(t, `
gateway:
  upstream: "http://127.0.0.1:11434"
transport:
  mode: "carrier-pigeon"
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestValidateRequiresUpstream(t *testing.T) {
	p := writeTemp(t, `
transport:
  mode: "local"
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for missing upstream")
	}
}
```

- [ ] **Step 3: Run test to verify it fails**

Run: `go test ./config/ -run TestLoad -v`
Expected: FAIL — `config` package / `Load` undefined (build error).

- [ ] **Step 4: Write the implementation**

Create `config/config.go`:
```go
// Package config loads and validates promptfence.yaml. One schema across all
// platforms; only path values differ per OS. Validation runs at load so the
// process fails fast at startup, never mid-request.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

const (
	ModeLocal = "local"
	ModeGRPC  = "grpc"

	defaultListen       = "127.0.0.1:8787"
	defaultMaxBodyBytes = 8 << 20 // 8 MiB
)

type Config struct {
	Gateway   GatewayConfig   `yaml:"gateway"`
	Transport TransportConfig `yaml:"transport"`
}

type GatewayConfig struct {
	Listen       string `yaml:"listen"`
	Upstream     string `yaml:"upstream"`
	MaxBodyBytes int64  `yaml:"max_body_bytes"`
}

type TransportConfig struct {
	Mode  string      `yaml:"mode"`
	Local LocalConfig `yaml:"local"`
	GRPC  GRPCConfig  `yaml:"grpc"`
}

type LocalConfig struct {
	Endpoint    string `yaml:"endpoint"`      // P2: UDS path / pipe name
	ShmMaxBytes int64  `yaml:"shm_max_bytes"` // P2: inline-vs-shm threshold
}

type GRPCConfig struct {
	Endpoint     string      `yaml:"endpoint"`
	TLS          bool        `yaml:"tls"`
	AuthTokenEnv string      `yaml:"auth_token_env"`
	TimeoutMS    int         `yaml:"timeout_ms"`
	KeepaliveMS  int         `yaml:"keepalive_ms"`
	MaxRecvBytes int64       `yaml:"max_recv_bytes"`
	Retry        RetryConfig `yaml:"retry"`
	Compression  string      `yaml:"compression"`
}

type RetryConfig struct {
	MaxAttempts int `yaml:"max_attempts"`
	BackoffMS   int `yaml:"backoff_ms"`
}

// Load reads and validates the config file at path.
func Load(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: read %s: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return Config{}, fmt.Errorf("config: parse %s: %w", path, err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c *Config) applyDefaults() {
	if c.Gateway.Listen == "" {
		c.Gateway.Listen = defaultListen
	}
	if c.Gateway.MaxBodyBytes == 0 {
		c.Gateway.MaxBodyBytes = defaultMaxBodyBytes
	}
}

// Validate enforces required fields and known enum values.
func (c Config) Validate() error {
	if c.Gateway.Upstream == "" {
		return fmt.Errorf("config: gateway.upstream is required")
	}
	switch c.Transport.Mode {
	case ModeLocal, ModeGRPC:
	default:
		return fmt.Errorf("config: transport.mode %q must be %q or %q", c.Transport.Mode, ModeLocal, ModeGRPC)
	}
	if c.Gateway.MaxBodyBytes < 0 {
		return fmt.Errorf("config: gateway.max_body_bytes must be >= 0")
	}
	return nil
}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test ./config/ -v`
Expected: PASS (all four tests).

- [ ] **Step 6: Commit**

```bash
git add config/ go.mod go.sum
git commit -m "feat(config): YAML config loader + validation for gateway/transport"
```

---

## Task 2: Stub engine

**Files:**
- Create: `engine/stub.go`
- Test: `engine/stub_test.go`

**Interfaces:**
- Consumes: `model.InterceptRequest`, `model.Verdict`, `model.Span`, `model.Redaction`, `model.FindingMeta` (from `github.com/promptfence/s0/model`).
- Produces:
  - `type Stub struct{}`
  - `func NewStub() *Stub`
  - `func (s *Stub) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)`
- Rules (precedence BLOCK > REDACT > WARN > ALLOW), all scanning only `ir.Body[span]` over `ir.PromptSpans`:
  - prompt text contains `CONFIDENTIAL` → **BLOCK**
  - regex `sk-[A-Za-z0-9]{20,}` or `AKIA[0-9A-Z]{16}` matches → **REDACT** those absolute spans
  - prompt text contains `internal` (case-insensitive) → **WARN**
  - else **ALLOW**

- [ ] **Step 1: Write the failing test**

Create `engine/stub_test.go`:
```go
package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/promptfence/s0/model"
)

// irWith builds an InterceptRequest whose single prompt span covers the whole body.
func irWith(text string) model.InterceptRequest {
	body := []byte(`{"messages":[{"role":"user","content":"` + text + `"}]}`)
	start := strings.Index(string(body), text)
	return model.InterceptRequest{
		Target:      model.TargetOpenAI,
		Body:        body,
		PromptSpans: []model.Span{{Offset: start, Len: len(text)}},
	}
}

func TestStubAllow(t *testing.T) {
	v, err := NewStub().Evaluate(context.Background(), irWith("hello world"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Action != model.ActionAllow {
		t.Errorf("action = %q, want allow", v.Action)
	}
}

func TestStubWarn(t *testing.T) {
	v, _ := NewStub().Evaluate(context.Background(), irWith("this is internal only"))
	if v.Action != model.ActionWarn {
		t.Errorf("action = %q, want warn", v.Action)
	}
}

func TestStubBlock(t *testing.T) {
	v, _ := NewStub().Evaluate(context.Background(), irWith("this is CONFIDENTIAL"))
	if v.Action != model.ActionBlock {
		t.Errorf("action = %q, want block", v.Action)
	}
	if v.Reason == "" {
		t.Error("block verdict should carry a reason")
	}
}

func TestStubRedactSpansSecret(t *testing.T) {
	ir := irWith("key sk-ABCDEFGHIJKLMNOPQRSTUV here")
	v, _ := NewStub().Evaluate(context.Background(), ir)
	if v.Action != model.ActionRedact {
		t.Fatalf("action = %q, want redact", v.Action)
	}
	if len(v.Redactions) != 1 {
		t.Fatalf("redactions = %d, want 1", len(v.Redactions))
	}
	got := string(ir.Body[v.Redactions[0].Span.Offset:v.Redactions[0].Span.End()])
	if got != "sk-ABCDEFGHIJKLMNOPQRSTUV" {
		t.Errorf("redacted span = %q", got)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./engine/ -v`
Expected: FAIL — `engine` package / `NewStub` undefined.

- [ ] **Step 3: Write the implementation**

Create `engine/stub.go`:
```go
// Package engine is a THROWAWAY stub of S1 for Phase 1. It returns a Verdict from
// a tiny fixed rule set so the gateway has something to enforce end-to-end. Real
// detection is a separate component (S1) and does not belong here.
package engine

import (
	"bytes"
	"context"
	"regexp"

	"github.com/promptfence/s0/model"
)

var secretRe = regexp.MustCompile(`sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}`)

type Stub struct{}

func NewStub() *Stub { return &Stub{} }

// Evaluate applies fixed rules with precedence BLOCK > REDACT > WARN > ALLOW.
func (s *Stub) Evaluate(_ context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	var redactions []model.Redaction
	warn := false

	for _, sp := range ir.PromptSpans {
		seg := ir.Body[sp.Offset:sp.End()]
		if bytes.Contains(seg, []byte("CONFIDENTIAL")) {
			return model.Verdict{
				Action:   model.ActionBlock,
				Reason:   "request contains a confidential marker",
				Findings: []model.FindingMeta{{Category: "policy", Rule: "confidential-marker"}},
			}, nil
		}
		for _, loc := range secretRe.FindAllIndex(seg, -1) {
			redactions = append(redactions, model.Redaction{
				Span: model.Span{Offset: sp.Offset + loc[0], Len: loc[1] - loc[0]},
			})
		}
		if bytes.Contains(bytes.ToLower(seg), []byte("internal")) {
			warn = true
		}
	}

	switch {
	case len(redactions) > 0:
		return model.Verdict{
			Action:     model.ActionRedact,
			Redactions: redactions,
			Reason:     "credential-like token detected",
			Findings:   []model.FindingMeta{{Category: "secret", Rule: "api-key"}},
		}, nil
	case warn:
		return model.Verdict{
			Action:   model.ActionWarn,
			Reason:   "request mentions internal information",
			Findings: []model.FindingMeta{{Category: "policy", Rule: "internal-mention"}},
		}, nil
	default:
		return model.Verdict{Action: model.ActionAllow}, nil
	}
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./engine/ -v`
Expected: PASS (all four tests).

- [ ] **Step 5: Commit**

```bash
git add engine/
git commit -m "feat(engine): throwaway stub S1 returning fixed-rule verdicts"
```

---

## Task 3: Transport interface + factory

**Files:**
- Create: `transport/transport.go`
- Test: `transport/transport_test.go`

**Interfaces:**
- Consumes: `config.Config`, `config.ModeLocal`, `config.ModeGRPC`, `model.InterceptRequest`, `model.Verdict`.
- Produces:
  - `type Verdicter interface { Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) }`
  - `func New(cfg config.Config, local Verdicter) (Verdicter, error)` — mode `local` returns `local` (in-process, Phase 1); mode `grpc` returns an explicit not-implemented error; unknown returns an error. (`engine.Stub` satisfies `Verdicter`.)

- [ ] **Step 1: Write the failing test**

Create `transport/transport_test.go`:
```go
package transport

import (
	"context"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

type fakeVerdicter struct{}

func (fakeVerdicter) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionAllow}, nil
}

func TestNewLocalReturnsProvided(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: config.ModeLocal}}
	v, err := New(cfg, fakeVerdicter{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if v == nil {
		t.Fatal("expected a Verdicter")
	}
}

func TestNewLocalRequiresEngine(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: config.ModeLocal}}
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("expected error when local engine is nil")
	}
}

func TestNewGRPCNotImplemented(t *testing.T) {
	cfg := config.Config{Transport: config.TransportConfig{Mode: config.ModeGRPC}}
	if _, err := New(cfg, fakeVerdicter{}); err == nil {
		t.Fatal("expected not-implemented error for grpc mode")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./transport/ -v`
Expected: FAIL — `transport` package / `New` undefined.

- [ ] **Step 3: Write the implementation**

Create `transport/transport.go`:
```go
// Package transport hides where S1 lives behind one interface. Phase 1 supports
// only the local (in-process) transport; grpc is config-selectable but wired in
// Phase 3. S0 code above this interface is transport-agnostic.
package transport

import (
	"context"
	"fmt"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// Verdicter is the S0->S1 seam: send an InterceptRequest, get a Verdict.
type Verdicter interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

// New selects the transport from config. In Phase 1, local mode returns the
// provided in-process engine directly; grpc mode is not yet implemented.
func New(cfg config.Config, local Verdicter) (Verdicter, error) {
	switch cfg.Transport.Mode {
	case config.ModeLocal:
		if local == nil {
			return nil, fmt.Errorf("transport: local mode requires an in-process engine")
		}
		return local, nil
	case config.ModeGRPC:
		return nil, fmt.Errorf("transport: grpc mode not implemented in this build (Phase 3)")
	default:
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Transport.Mode)
	}
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./transport/ -v`
Expected: PASS (all three tests).

- [ ] **Step 5: Commit**

```bash
git add transport/
git commit -m "feat(transport): Verdicter interface + config-driven factory (local; grpc stubbed)"
```

---

## Task 4: Gateway (capture → normalize → verdict → enforce → forward)

**Files:**
- Create: `gateway/gateway.go`
- Test: `gateway/gateway_test.go`

**Interfaces:**
- Consumes: `config.GatewayConfig`, `transport.Verdicter`, `normalize.Normalize`, `enforce.RewriteBody`, `enforce.BlockResponse`, `enforce.Notice`, `model.*`.
- Produces:
  - `func New(cfg config.GatewayConfig, v transport.Verdicter) (*Gateway, error)`
  - `type Gateway struct { ... }` implementing `http.Handler` (`ServeHTTP`).
  - Response header `X-PromptFence-Notice` carries WARN/REDACT notice text.

- [ ] **Step 1: Write the failing test**

Create `gateway/gateway_test.go`:
```go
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./gateway/ -v`
Expected: FAIL — `gateway` package / `New` undefined.

- [ ] **Step 3: Write the implementation**

Create `gateway/gateway.go`:
```go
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
}

func New(cfg config.GatewayConfig, v Verdicter) (*Gateway, error) {
	if v == nil {
		return nil, fmt.Errorf("gateway: nil verdicter")
	}
	u, err := url.Parse(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("gateway: bad upstream %q: %w", cfg.Upstream, err)
	}
	return &Gateway{cfg: cfg, v: v, upstream: u, client: &http.Client{}}, nil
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
	ir, err := normalize.Normalize(uuid.NewString(), model.SourceLocalGateway, model.TargetUnknown, r.Host, r.URL.Path, body)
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
```

- [ ] **Step 4: Add the UUID dependency**

Run:
```bash
go get github.com/google/uuid@v1.6.0
```
Expected: `go.mod` gains `github.com/google/uuid v1.6.0`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test ./gateway/ -v`
Expected: PASS (all six tests: allow/redact/block/oversized/engine-error/unparseable).

- [ ] **Step 6: Commit**

```bash
git add gateway/ go.mod go.sum
git commit -m "feat(gateway): loopback capture + normalize + verdict + enforce + fail-closed"
```

---

## Task 5: cmd entrypoint + example config

**Files:**
- Create: `cmd/promptfence/main.go`
- Create: `promptfence.example.yaml`

**Interfaces:**
- Consumes: `config.Load`, `engine.NewStub`, `transport.New`, `gateway.New`, `http.Server`.
- Produces: a runnable binary `promptfence` that listens on `cfg.Gateway.Listen`.

- [ ] **Step 1: Write the example config**

Create `promptfence.example.yaml`:
```yaml
gateway:
  listen: "127.0.0.1:8787"
  upstream: "http://127.0.0.1:11434"   # e.g. Ollama; any OpenAI-compatible local server
  max_body_bytes: 8388608              # 8 MiB

transport:
  mode: "local"                        # "local" (in-process engine) | "grpc" (Phase 3)
  local: {}
  grpc:
    endpoint: "dns:///s1.example.com:443"
    tls: true
    auth_token_env: "PF_S1_TOKEN"
    timeout_ms: 5000
    keepalive_ms: 30000
    max_recv_bytes: 16777216
    retry: { max_attempts: 3, backoff_ms: 200 }
    compression: "gzip"
```

- [ ] **Step 2: Write main**

Create `cmd/promptfence/main.go`:
```go
// Command promptfence runs the S0 loopback gateway (Phase 1). It loads config,
// builds the in-process engine + transport + gateway, and serves on the
// configured loopback address.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/transport"
)

func main() {
	configPath := flag.String("config", "promptfence.yaml", "path to config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	v, err := transport.New(cfg, engine.NewStub())
	if err != nil {
		log.Fatalf("transport: %v", err)
	}

	gw, err := gateway.New(cfg.Gateway, v)
	if err != nil {
		log.Fatalf("gateway: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.Gateway.Listen,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("PromptFence S0 gateway listening on %s -> %s (transport: %s)",
		cfg.Gateway.Listen, cfg.Gateway.Upstream, cfg.Transport.Mode)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
```

- [ ] **Step 3: Verify it builds**

Run: `go build ./...`
Expected: no output, exit 0.

- [ ] **Step 4: Verify the full suite is green**

Run: `go test ./...`
Expected: PASS for `config`, `engine`, `transport`, `gateway`, plus the existing `model`, `normalize`, `enforce`, `attach`.

- [ ] **Step 5: Manual smoke test (optional but recommended)**

Run a fake upstream and the gateway, then curl:
```bash
# terminal A: a fake upstream that echoes
python3 -c "import http.server,socketserver;socketserver.TCPServer(('127.0.0.1',11434),type('H',(http.server.BaseHTTPRequestHandler,),{'do_POST':lambda s:(s.send_response(200),s.end_headers(),s.wfile.write(b'{\"ok\":true}'))})).serve_forever()" &

# terminal A: run gateway against the example config
cp promptfence.example.yaml promptfence.yaml
go run ./cmd/promptfence --config promptfence.yaml &

# BLOCK: should return 403, upstream not hit
curl -s -o /dev/null -w "%{http_code}\n" -H 'Host: api.openai.com' \
  -X POST http://127.0.0.1:8787/v1/chat/completions \
  -d '{"messages":[{"role":"user","content":"CONFIDENTIAL"}]}'   # expect 403

# REDACT: should return 200; secret never reaches upstream
curl -s -H 'Host: api.openai.com' \
  -X POST http://127.0.0.1:8787/v1/chat/completions \
  -d '{"messages":[{"role":"user","content":"sk-ABCDEFGHIJKLMNOPQRSTUV"}]}'  # expect 200
```
Expected: first curl prints `403`; second returns 200. Stop the background jobs afterward (`kill %1 %2`).

- [ ] **Step 6: Commit**

```bash
git add cmd/ promptfence.example.yaml
git commit -m "feat(cmd): promptfence gateway entrypoint + example config"
```

---

## Self-Review

**Spec coverage (Phase 1 rows only):**
- Config-driven transport (local|grpc), YAML → Task 1. ✅
- Verdicter interface + local in-process + grpc-not-implemented → Task 3. ✅
- Stub engine returns Action; S0 only enforces → Tasks 2 + 4. ✅
- Gateway capture → normalize → verdict → enforce → forward → Task 4. ✅
- Fail-closed (oversized / unparseable / engine down / block) → Task 4 tests. ✅
- `cmd/` runnable + example config → Task 5. ✅
- Egress-only (response streamed untouched) → Task 4 `forward`. ✅
- Loopback-only bind → config default + Task 5. ✅
- Phase 2/3 (proto, shm, gRPC) intentionally absent. ✅

**Placeholder scan:** no TBD/TODO; every code step is complete and compilable.

**Type consistency:** `Verdicter.Evaluate(ctx, model.InterceptRequest) (model.Verdict, error)` is identical across engine, transport, and gateway. `config` field/constant names (`ModeLocal`, `ModeGRPC`, `GatewayConfig.MaxBodyBytes`) match their uses. `model` symbols used (`SourceLocalGateway`, `TargetUnknown`, `TargetOpenAI`, `ActionAllow/Warn/Redact/Block`, `Span`, `Redaction`, `FindingMeta`) all exist in `model/model.go`.

**Note on deviation from spec §5:** `proto/` (protobuf messages + conversion) is deferred to Phase 2. The Phase 1 local transport is in-process and serializes nothing, so protobuf would be unused code now; it is first needed for the separate-process IPC in Phase 2.
