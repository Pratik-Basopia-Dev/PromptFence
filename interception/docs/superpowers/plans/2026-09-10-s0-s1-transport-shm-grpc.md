# S0↔S1 Configurable Transport (Shared Memory + gRPC) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the S0↔S1 boundary a configurable transport with two carriers — `shared_memory` (default, local mmap arena + UDS control channel) and `grpc` (local UDS or remote TLS/mTLS) — with S1 hosted in a separate process.

**Architecture:** One protobuf schema defines `InterceptRequest`/`Verdict`; `model↔proto` converters are shared by both carriers. `transport.NewClient(cfg)` returns a `Client` that satisfies the gateway's structural `Verdicter`; `transport.Serve(cfg, engine)` hosts the stub engine in `cmd/s1`. gRPC rides the proto message over a unary RPC; shared_memory writes the same proto bytes into a file-backed mmap arena and signals over a Unix-domain-socket control channel. The gateway is untouched.

**Tech Stack:** Go 1.25, `google.golang.org/grpc`, `google.golang.org/protobuf`, `golang.org/x/sys`, `protoc` (+ `protoc-gen-go`, `protoc-gen-go-grpc`) for codegen (generated Go committed).

## Global Constraints

- Module path: `github.com/promptfence/s0`; Go 1.26 (bumped from 1.25: `golang.org/x/sys` requires Go ≥ 1.26; toolchain auto-downloads).
- Two transport modes only: `shared_memory` (default) | `grpc`. No `inprocess` mode.
- **Fail-closed:** any transport error surfaces as a Go error to the gateway, which refuses (502). Never partially forward.
- **Leak-free:** logs and error strings never contain prompt/attachment/token bytes. Reasons are short and content-free.
- **Local-first:** `shared_memory` is same-box only. `grpc` over `tcp://` (remote) MUST require `tls.enabled=true`, MUST forbid `insecure_skip_verify=true`, and MUST require authentication (auth-token env and/or mTLS cert+key). `grpc` over `unix://` may skip TLS.
- **Cross-OS:** code must build for `linux`, `darwin`, `windows`. mmap lives behind build-tagged files. Runtime tests run on Linux (this box); Windows/macOS get cross-compile checks only.
- **Coverage:** target ≥95% statement coverage per package (verified with `go test -cover`). Favor table-driven tests with explicit corner cases.
- Bounds-check every attacker-influenceable length before use (proto sizes, control frames, slot lengths).

---

### Task 1: Dependencies + protobuf schema + generated code

**Files:**
- Modify: `go.mod`, `go.sum`
- Create: `proto/s1.proto`
- Create (generated, committed): `proto/s1.pb.go`, `proto/s1_grpc.pb.go`
- Create: `proto/doc.go` (package doc + `//go:generate` directive)

**Interfaces:**
- Produces: package `pb` (import `github.com/promptfence/s0/proto`) with types `pb.InterceptRequest`, `pb.Verdict`, `pb.Span`, `pb.AttachmentRef`, `pb.Redaction`, `pb.FindingMeta`, and gRPC `pb.S1Client` / `pb.S1Server` / `pb.RegisterS1Server` / `pb.NewS1Client` with a unary `Evaluate` RPC.

- [ ] **Step 1: Add dependencies**

Run:
```bash
cd /home/ns-pbasopia/PromptFence/interception
go get google.golang.org/grpc@latest google.golang.org/protobuf@latest golang.org/x/sys@latest
```
Expected: `go.mod` gains the three requires; `go.sum` updated.

- [ ] **Step 2: Write the proto schema**

Create `proto/s1.proto`:
```proto
syntax = "proto3";
package promptfence.s1;
option go_package = "github.com/promptfence/s0/proto;pb";

message Span { int64 offset = 1; int64 len = 2; }

message AttachmentRef {
  string name = 1;
  string mime = 2;
  string kind = 3;   // inline_base64 | path | external_url | unknown
  Span   span = 4;
  string path = 5;
  string url  = 6;
}

message InterceptRequest {
  string id = 1;
  string source = 2;
  string target = 3;
  string endpoint = 4;
  string host = 5;
  string path = 6;
  string model = 7;
  bytes  body = 8;
  repeated Span prompt_spans = 9;
  repeated AttachmentRef attachments = 10;
}

message Redaction { Span span = 1; bytes replacement = 2; }
message FindingMeta { string category = 1; string rule = 2; }

message Verdict {
  string action = 1;   // allow | warn | redact | block
  string reason = 2;
  repeated Redaction redactions = 3;
  repeated FindingMeta findings = 4;
}

service S1 { rpc Evaluate(InterceptRequest) returns (Verdict); }
```

- [ ] **Step 3: Write the generate directive**

Create `proto/doc.go`:
```go
// Package pb holds the generated protobuf/gRPC types for the S0<->S1 seam.
// It is the single serialization schema used by both the grpc and shared_memory
// carriers. Regenerate with `go generate ./proto`.
package pb

//go:generate protoc --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative s1.proto
```

- [ ] **Step 4: Generate the Go code**

Run (install plugins first if absent):
```bash
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
cd proto && PATH="$PATH:$(go env GOPATH)/bin" go generate ./... && cd ..
```
Expected: `proto/s1.pb.go` and `proto/s1_grpc.pb.go` created.

- [ ] **Step 5: Verify build**

Run: `go build ./proto/...`
Expected: builds clean.

- [ ] **Step 6: Commit**

```bash
git add go.mod go.sum proto/
git commit -m "feat(s0): add S0<->S1 protobuf schema + generated gRPC code"
```

---

### Task 2: model ↔ proto conversion

**Files:**
- Create: `transport/convert.go`
- Test: `transport/convert_test.go`

**Interfaces:**
- Consumes: `pb.*` (Task 1), `model.*`.
- Produces (package `transport`, unexported — used by both carriers):
  - `func reqToProto(model.InterceptRequest) *pb.InterceptRequest`
  - `func reqFromProto(*pb.InterceptRequest) model.InterceptRequest`
  - `func verdictToProto(model.Verdict) *pb.Verdict`
  - `func verdictFromProto(*pb.Verdict) model.Verdict`

- [ ] **Step 1: Write the failing test**

Create `transport/convert_test.go`:
```go
package transport

import (
	"reflect"
	"testing"

	"github.com/promptfence/s0/model"
)

func TestRequestRoundTrip(t *testing.T) {
	in := model.InterceptRequest{
		ID: "id1", Source: model.SourceLocalGateway, Target: model.TargetOpenAI,
		Endpoint: model.EndpointChat, Host: "h", Path: "/v1/chat/completions",
		Model: "gpt-4o", Body: []byte(`{"a":1}`),
		PromptSpans: []model.Span{{Offset: 1, Len: 2}, {Offset: 3, Len: 4}},
		Attachments: []model.AttachmentRef{
			{Name: "a", MIME: "text/plain", Kind: model.AttachInlineBase64, Span: model.Span{Offset: 5, Len: 6}},
			{Name: "b", Kind: model.AttachPath, Path: "/tmp/x"},
			{Name: "c", Kind: model.AttachExternalURL, URL: "https://x"},
			{Kind: model.AttachUnknown},
		},
	}
	got := reqFromProto(reqToProto(in))
	if !reflect.DeepEqual(in, got) {
		t.Fatalf("round trip mismatch:\n in=%+v\ngot=%+v", in, got)
	}
}

func TestRequestRoundTripEmpty(t *testing.T) {
	in := model.InterceptRequest{ID: "x"}
	got := reqFromProto(reqToProto(in))
	if got.ID != "x" || len(got.PromptSpans) != 0 || len(got.Attachments) != 0 || len(got.Body) != 0 {
		t.Fatalf("empty round trip wrong: %+v", got)
	}
}

func TestVerdictRoundTrip(t *testing.T) {
	in := model.Verdict{
		Action: model.ActionRedact, Reason: "why",
		Redactions: []model.Redaction{
			{Span: model.Span{Offset: 1, Len: 2}, Replacement: []byte("X")},
			{Span: model.Span{Offset: 3, Len: 4}}, // nil replacement
		},
		Findings: []model.FindingMeta{{Category: "secret", Rule: "r1"}},
	}
	got := verdictFromProto(verdictToProto(in))
	if !reflect.DeepEqual(in, got) {
		t.Fatalf("verdict round trip mismatch:\n in=%+v\ngot=%+v", in, got)
	}
}

func TestVerdictRoundTripEmpty(t *testing.T) {
	got := verdictFromProto(verdictToProto(model.Verdict{Action: model.ActionAllow}))
	if got.Action != model.ActionAllow || len(got.Redactions) != 0 || len(got.Findings) != 0 {
		t.Fatalf("empty verdict wrong: %+v", got)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./transport/ -run TestRequest -v`
Expected: FAIL — `undefined: reqToProto`.

- [ ] **Step 3: Write the implementation**

Create `transport/convert.go`:
```go
package transport

import (
	"github.com/promptfence/s0/model"
	pb "github.com/promptfence/s0/proto"
)

func spanToProto(s model.Span) *pb.Span { return &pb.Span{Offset: int64(s.Offset), Len: int64(s.Len)} }

func spanFromProto(s *pb.Span) model.Span {
	if s == nil {
		return model.Span{}
	}
	return model.Span{Offset: int(s.Offset), Len: int(s.Len)}
}

func reqToProto(ir model.InterceptRequest) *pb.InterceptRequest {
	p := &pb.InterceptRequest{
		Id: ir.ID, Source: string(ir.Source), Target: string(ir.Target),
		Endpoint: string(ir.Endpoint), Host: ir.Host, Path: ir.Path,
		Model: ir.Model, Body: ir.Body,
	}
	for _, s := range ir.PromptSpans {
		p.PromptSpans = append(p.PromptSpans, spanToProto(s))
	}
	for _, a := range ir.Attachments {
		p.Attachments = append(p.Attachments, &pb.AttachmentRef{
			Name: a.Name, Mime: a.MIME, Kind: string(a.Kind),
			Span: spanToProto(a.Span), Path: a.Path, Url: a.URL,
		})
	}
	return p
}

func reqFromProto(p *pb.InterceptRequest) model.InterceptRequest {
	ir := model.InterceptRequest{
		ID: p.Id, Source: model.Source(p.Source), Target: model.Target(p.Target),
		Endpoint: model.EndpointClass(p.Endpoint), Host: p.Host, Path: p.Path,
		Model: p.Model, Body: p.Body,
	}
	for _, s := range p.PromptSpans {
		ir.PromptSpans = append(ir.PromptSpans, spanFromProto(s))
	}
	for _, a := range p.Attachments {
		ir.Attachments = append(ir.Attachments, model.AttachmentRef{
			Name: a.Name, MIME: a.Mime, Kind: model.AttachmentKind(a.Kind),
			Span: spanFromProto(a.Span), Path: a.Path, URL: a.Url,
		})
	}
	return ir
}

func verdictToProto(v model.Verdict) *pb.Verdict {
	p := &pb.Verdict{Action: string(v.Action), Reason: v.Reason}
	for _, r := range v.Redactions {
		p.Redactions = append(p.Redactions, &pb.Redaction{Span: spanToProto(r.Span), Replacement: r.Replacement})
	}
	for _, f := range v.Findings {
		p.Findings = append(p.Findings, &pb.FindingMeta{Category: f.Category, Rule: f.Rule})
	}
	return p
}

func verdictFromProto(p *pb.Verdict) model.Verdict {
	v := model.Verdict{Action: model.Action(p.Action), Reason: p.Reason}
	for _, r := range p.Redactions {
		v.Redactions = append(v.Redactions, model.Redaction{Span: spanFromProto(r.Span), Replacement: r.Replacement})
	}
	for _, f := range p.Findings {
		v.Findings = append(v.Findings, model.FindingMeta{Category: f.Category, Rule: f.Rule})
	}
	return v
}
```
Note: proto `bytes` decode to `[]byte(nil)` when empty, matching model's zero value, so `reflect.DeepEqual` holds. Empty `Body` on encode is `nil` — set `Body: ir.Body` (nil stays nil).

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./transport/ -run 'TestRequest|TestVerdict' -v`
Expected: PASS (all four).

- [ ] **Step 5: Commit**

```bash
git add transport/convert.go transport/convert_test.go
git commit -m "feat(transport): model<->proto conversion for both carriers"
```

---

### Task 3: Transport config + validation

**Files:**
- Modify: `config/config.go`
- Test: `config/config_test.go` (add transport cases)

**Interfaces:**
- Produces:
  - `config.TransportConfig{Mode string, SharedMemory SharedMemoryConfig, GRPC GRPCConfig}`
  - `config.SharedMemoryConfig{ControlSocket, ArenaPath string; Slots int; SlotBytes int64; AuthTokenEnv string; DialTimeoutMS, CallTimeoutMS int}` with `DialTimeout()`, `CallTimeout()` accessors.
  - `config.GRPCConfig{Address, AuthTokenEnv string; DialTimeoutMS, CallTimeoutMS, KeepaliveMS int; TLS TLSConfig}` with `DialTimeout()`, `CallTimeout()`, `Keepalive()` accessors.
  - `config.TLSConfig{Enabled, InsecureSkipVerify bool; ServerName, CAFile, CertFile, KeyFile string}`
  - Constants `config.ModeSharedMemory = "shared_memory"`, `config.ModeGRPC = "grpc"`.
  - `config.Config` gains `Transport TransportConfig` (yaml `transport`).
  - `func config.ParseAddress(addr string) (network, address string, err error)` (restored).

- [ ] **Step 1: Write the failing tests**

Append to `config/config_test.go`:
```go
func TestLoadDefaultsSharedMemory(t *testing.T) {
	c, err := Load(writeTemp(t, "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Transport.Mode != ModeSharedMemory {
		t.Errorf("default mode = %q, want shared_memory", c.Transport.Mode)
	}
	if c.Transport.SharedMemory.Slots <= 0 || c.Transport.SharedMemory.SlotBytes <= 0 {
		t.Errorf("shm defaults not applied: %+v", c.Transport.SharedMemory)
	}
}

func TestValidateShmSlotBytesMustCoverBody(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n  max_body_bytes: 2000000\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"unix:///t/s.sock\"\n    arena_path: \"/t/a\"\n    slot_bytes: 1000000\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: slot_bytes < max_body_bytes")
	}
}

func TestValidateShmControlSocketMustBeUnix(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"tcp://127.0.0.1:9\"\n    arena_path: \"/t/a\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: shm control_socket must be unix")
	}
}

func TestValidateGRPCRemoteRequiresTLSAndAuth(t *testing.T) {
	// tcp without tls -> error
	noTLS := "gateway:\n  upstream: \"https://api.openai.com\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"tcp://s1.example.com:8443\"\n"
	if _, err := Load(writeTemp(t, noTLS)); err == nil {
		t.Fatal("expected error: grpc tcp requires tls")
	}
	// tls enabled but no auth -> error
	noAuth := "gateway:\n  upstream: \"https://api.openai.com\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"tcp://s1.example.com:8443\"\n    tls:\n      enabled: true\n"
	if _, err := Load(writeTemp(t, noAuth)); err == nil {
		t.Fatal("expected error: grpc remote requires auth")
	}
	// insecure_skip_verify -> error
	skip := "gateway:\n  upstream: \"https://api.openai.com\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"tcp://s1.example.com:8443\"\n    auth_token_env: T\n    tls:\n      enabled: true\n      insecure_skip_verify: true\n"
	if _, err := Load(writeTemp(t, skip)); err == nil {
		t.Fatal("expected error: insecure_skip_verify forbidden for remote")
	}
}

func TestValidateGRPCLocalUnixOK(t *testing.T) {
	ok := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"unix:///run/s1.sock\"\n"
	if _, err := Load(writeTemp(t, ok)); err != nil {
		t.Fatalf("grpc unix local should be accepted: %v", err)
	}
}

func TestValidateRejectsUnknownMode(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\ntransport:\n  mode: carrier-pigeon\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestParseAddress(t *testing.T) {
	cases := []struct{ in, network, address string; wantErr bool }{
		{"unix:///run/s1.sock", "unix", "/run/s1.sock", false},
		{"tcp://127.0.0.1:8443", "tcp", "127.0.0.1:8443", false},
		{"tcp://noport", "", "", true},
		{"unix://", "", "", true},
		{"ftp://x", "", "", true},
		{"::::", "", "", true},
	}
	for _, c := range cases {
		n, a, err := ParseAddress(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseAddress(%q): expected error", c.in)
			}
			continue
		}
		if err != nil || n != c.network || a != c.address {
			t.Errorf("ParseAddress(%q)=(%q,%q,%v)", c.in, n, a, err)
		}
	}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./config/ -run 'Transport|Shm|GRPC|Mode|ParseAddress|SharedMemory' -v`
Expected: FAIL — undefined `ModeSharedMemory`, `Transport`, etc.

- [ ] **Step 3: Implement config**

In `config/config.go` add mode constants and transport defaults near the existing `const` blocks:
```go
// Transport modes.
const (
	ModeSharedMemory = "shared_memory"
	ModeGRPC         = "grpc"
)

const (
	defaultSlots        = 8
	defaultSlotBytes    = 16 << 20 // 16 MiB (>= default body + envelope)
	defaultDialMS       = 2_000
	defaultCallMS       = 5_000
	defaultKeepaliveMS  = 30_000
	defaultControlSock  = "unix:///run/promptfence/s1-control.sock"
	defaultArenaPath    = "/run/promptfence/s1-arena"
	defaultGRPCAddress  = "unix:///run/promptfence/s1.sock"
)
```
Add the `Transport` field to `Config`:
```go
type Config struct {
	Gateway   GatewayConfig   `yaml:"gateway"`
	Transport TransportConfig `yaml:"transport"`
}
```
Add the transport types:
```go
type TransportConfig struct {
	Mode         string             `yaml:"mode"`
	SharedMemory SharedMemoryConfig `yaml:"shared_memory"`
	GRPC         GRPCConfig         `yaml:"grpc"`
}

type SharedMemoryConfig struct {
	ControlSocket string `yaml:"control_socket"`
	ArenaPath     string `yaml:"arena_path"`
	Slots         int    `yaml:"slots"`
	SlotBytes     int64  `yaml:"slot_bytes"`
	AuthTokenEnv  string `yaml:"auth_token_env"`
	DialTimeoutMS int    `yaml:"dial_timeout_ms"`
	CallTimeoutMS int    `yaml:"call_timeout_ms"`
}

func (s SharedMemoryConfig) DialTimeout() time.Duration { return ms(s.DialTimeoutMS) }
func (s SharedMemoryConfig) CallTimeout() time.Duration { return ms(s.CallTimeoutMS) }

type GRPCConfig struct {
	Address       string    `yaml:"address"`
	AuthTokenEnv  string    `yaml:"auth_token_env"`
	DialTimeoutMS int       `yaml:"dial_timeout_ms"`
	CallTimeoutMS int       `yaml:"call_timeout_ms"`
	KeepaliveMS   int       `yaml:"keepalive_ms"`
	TLS           TLSConfig `yaml:"tls"`
}

func (g GRPCConfig) DialTimeout() time.Duration { return ms(g.DialTimeoutMS) }
func (g GRPCConfig) CallTimeout() time.Duration { return ms(g.CallTimeoutMS) }
func (g GRPCConfig) Keepalive() time.Duration   { return ms(g.KeepaliveMS) }

type TLSConfig struct {
	Enabled            bool   `yaml:"enabled"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	ServerName         string `yaml:"server_name"`
	CAFile             string `yaml:"ca_file"`
	CertFile           string `yaml:"cert_file"`
	KeyFile            string `yaml:"key_file"`
}
```
Extend `applyDefaults` (after the gateway defaults):
```go
	t := &c.Transport
	if t.Mode == "" {
		t.Mode = ModeSharedMemory
	}
	if t.SharedMemory.ControlSocket == "" {
		t.SharedMemory.ControlSocket = defaultControlSock
	}
	if t.SharedMemory.ArenaPath == "" {
		t.SharedMemory.ArenaPath = defaultArenaPath
	}
	setDefaultInt(&t.SharedMemory.Slots, defaultSlots)
	setDefaultInt64(&t.SharedMemory.SlotBytes, defaultSlotBytes)
	setDefaultInt(&t.SharedMemory.DialTimeoutMS, defaultDialMS)
	setDefaultInt(&t.SharedMemory.CallTimeoutMS, defaultCallMS)
	if t.GRPC.Address == "" {
		t.GRPC.Address = defaultGRPCAddress
	}
	setDefaultInt(&t.GRPC.DialTimeoutMS, defaultDialMS)
	setDefaultInt(&t.GRPC.CallTimeoutMS, defaultCallMS)
	setDefaultInt(&t.GRPC.KeepaliveMS, defaultKeepaliveMS)
```
Extend `Validate`:
```go
func (c Config) Validate() error {
	if err := c.Gateway.validate(); err != nil {
		return err
	}
	return c.Transport.validate(c.Gateway.MaxBodyBytes)
}

func (t TransportConfig) validate(maxBody int64) error {
	switch t.Mode {
	case ModeSharedMemory:
		return t.SharedMemory.validate(maxBody)
	case ModeGRPC:
		return t.GRPC.validate()
	default:
		return fmt.Errorf("config: transport.mode %q must be %q or %q", t.Mode, ModeSharedMemory, ModeGRPC)
	}
}

func (s SharedMemoryConfig) validate(maxBody int64) error {
	if s.ArenaPath == "" {
		return fmt.Errorf("config: transport.shared_memory.arena_path is required")
	}
	network, _, err := ParseAddress(s.ControlSocket)
	if err != nil {
		return fmt.Errorf("config: transport.shared_memory.control_socket %q invalid: %w", s.ControlSocket, err)
	}
	if network != "unix" {
		return fmt.Errorf("config: transport.shared_memory.control_socket must be unix:// (got %q)", network)
	}
	if s.Slots <= 0 {
		return fmt.Errorf("config: transport.shared_memory.slots must be > 0")
	}
	if s.SlotBytes < maxBody {
		return fmt.Errorf("config: transport.shared_memory.slot_bytes (%d) must be >= gateway.max_body_bytes (%d), plus envelope headroom", s.SlotBytes, maxBody)
	}
	return nil
}

func (g GRPCConfig) validate() error {
	if g.Address == "" {
		return fmt.Errorf("config: transport.grpc.address is required")
	}
	network, address, err := ParseAddress(g.Address)
	if err != nil {
		return fmt.Errorf("config: transport.grpc.address %q invalid: %w", g.Address, err)
	}
	if (g.TLS.CertFile == "") != (g.TLS.KeyFile == "") {
		return fmt.Errorf("config: transport.grpc.tls cert_file and key_file must be set together")
	}
	if network == "tcp" {
		if _, _, err := net.SplitHostPort(address); err != nil {
			return fmt.Errorf("config: transport.grpc.address %q is not host:port: %w", address, err)
		}
		if !g.TLS.Enabled {
			return fmt.Errorf("config: transport.grpc over tcp requires tls.enabled=true")
		}
		if g.TLS.InsecureSkipVerify {
			return fmt.Errorf("config: transport.grpc.tls.insecure_skip_verify must be false for remote")
		}
		if g.AuthTokenEnv == "" && g.TLS.CertFile == "" {
			return fmt.Errorf("config: transport.grpc remote requires auth: set auth_token_env or an mTLS cert_file/key_file")
		}
	}
	return nil
}
```
Restore `ParseAddress` and ensure `isLoopbackHost` still present:
```go
func ParseAddress(addr string) (network, address string, err error) {
	u, err := url.Parse(addr)
	if err != nil {
		return "", "", err
	}
	switch u.Scheme {
	case "unix":
		p := u.Path
		if u.Host != "" {
			p = u.Host + u.Path
		}
		if p == "" {
			return "", "", fmt.Errorf("unix address has empty path")
		}
		return "unix", p, nil
	case "tcp":
		if u.Host == "" {
			return "", "", fmt.Errorf("tcp address has empty host:port")
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil {
			return "", "", fmt.Errorf("tcp address %q is not host:port: %w", u.Host, err)
		}
		return "tcp", u.Host, nil
	default:
		return "", "", fmt.Errorf("address scheme %q must be unix or tcp", u.Scheme)
	}
}
```
Ensure imports include `"net"`, `"net/url"`, `"time"`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./config/ -v`
Expected: PASS (existing gateway tests + new transport tests).

- [ ] **Step 5: Commit**

```bash
git add config/config.go config/config_test.go
git commit -m "feat(config): shared_memory + grpc transport config and validation"
```

---

### Task 4: Transport seam skeleton (Client, Evaluator, dispatch)

**Files:**
- Create: `transport/transport.go`
- Test: `transport/transport_test.go`

**Interfaces:**
- Produces:
  - `type Evaluator interface { Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) }`
  - `type Client interface { Evaluate(ctx, model.InterceptRequest)(model.Verdict,error); io.Closer }`
  - `type Server interface { io.Closer }` (returned by Serve)
  - `func NewClient(cfg config.TransportConfig) (Client, error)`
  - `func Serve(cfg config.TransportConfig, e Evaluator) (Server, error)`
  - `var ErrEvaluate = errors.New("transport: evaluate failed")` (generic, content-free)
- Consumes: `config` (Task 3), later `newSHMClient`/`newGRPCClient`/`serveSHM`/`serveGRPC`.

- [ ] **Step 1: Write the failing test**

Create `transport/transport_test.go`:
```go
package transport

import (
	"testing"

	"github.com/promptfence/s0/config"
)

func TestNewClientUnknownMode(t *testing.T) {
	if _, err := NewClient(config.TransportConfig{Mode: "nope"}); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestServeUnknownMode(t *testing.T) {
	if _, err := Serve(config.TransportConfig{Mode: "nope"}, nil); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestServeNilEvaluator(t *testing.T) {
	if _, err := Serve(config.TransportConfig{Mode: config.ModeSharedMemory}, nil); err == nil {
		t.Fatal("expected error for nil evaluator")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./transport/ -run 'TestNewClientUnknownMode|TestServe' -v`
Expected: FAIL — `undefined: NewClient`.

- [ ] **Step 3: Implement the dispatch skeleton**

Create `transport/transport.go`:
```go
// Package transport carries the S0<->S1 seam: an S0-side Client that satisfies
// the gateway's Verdicter, and an S1-side Server that hosts an Evaluator. Two
// carriers are selectable by config: shared_memory (default) and grpc.
package transport

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// ErrEvaluate is the content-free error the gateway maps to a 502. Concrete
// carriers wrap their low-level failures so no prompt/token bytes ever leak.
var ErrEvaluate = errors.New("transport: evaluate failed")

// Evaluator is the S1-side seam. engine.Stub satisfies it.
type Evaluator interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

// Client is the S0-side handle. Its Evaluate signature matches gateway.Verdicter,
// so it is passed straight to gateway.New without transport importing gateway.
type Client interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
	io.Closer
}

// Server is a running S1 host.
type Server interface {
	io.Closer
}

// NewClient dials the S1 host per cfg.Mode.
func NewClient(cfg config.TransportConfig) (Client, error) {
	switch cfg.Mode {
	case config.ModeSharedMemory:
		return newSHMClient(cfg.SharedMemory)
	case config.ModeGRPC:
		return newGRPCClient(cfg.GRPC)
	default:
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Mode)
	}
}

// Serve hosts e for S0 clients per cfg.Mode.
func Serve(cfg config.TransportConfig, e Evaluator) (Server, error) {
	if e == nil {
		return nil, fmt.Errorf("transport: nil evaluator")
	}
	switch cfg.Mode {
	case config.ModeSharedMemory:
		return serveSHM(cfg.SharedMemory, e)
	case config.ModeGRPC:
		return serveGRPC(cfg.GRPC, e)
	default:
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Mode)
	}
}
```
Add temporary stubs so the package compiles before Tasks 5–10 fill them in — create `transport/stubs.go`:
```go
package transport

import (
	"fmt"

	"github.com/promptfence/s0/config"
)

// These are replaced by the real implementations in later tasks.
func newSHMClient(config.SharedMemoryConfig) (Client, error) {
	return nil, fmt.Errorf("shm client not implemented")
}
func newGRPCClient(config.GRPCConfig) (Client, error) {
	return nil, fmt.Errorf("grpc client not implemented")
}
func serveSHM(config.SharedMemoryConfig, Evaluator) (Server, error) {
	return nil, fmt.Errorf("shm server not implemented")
}
func serveGRPC(config.GRPCConfig, Evaluator) (Server, error) {
	return nil, fmt.Errorf("grpc server not implemented")
}
```
Note: as Tasks 6–10 implement each real function, delete its stub from `stubs.go`. When `stubs.go` is empty, delete the file.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./transport/ -run 'TestNewClientUnknownMode|TestServe' -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add transport/transport.go transport/stubs.go transport/transport_test.go
git commit -m "feat(transport): mode dispatch seam (Client/Server/Evaluator)"
```

---

### Task 5: Cross-platform mmap arena

**Files:**
- Create: `transport/arena.go` (portable layout + bounds)
- Create: `transport/arena_unix.go` (`//go:build !windows`)
- Create: `transport/arena_windows.go` (`//go:build windows`)
- Test: `transport/arena_test.go`

**Interfaces:**
- Produces (package `transport`, unexported):
  - `const arenaMagic = "PFSM"`, `arenaVersion = 1`, `arenaHeaderSize = 32`
  - `func slotStride(slotBytes int64) int64` = `4 + slotBytes`
  - `func arenaSize(slots int, slotBytes int64) int64` = `arenaHeaderSize + int64(slots)*slotStride(slotBytes)`
  - `type arena struct { buf []byte; closer io.Closer; slots int; slotBytes int64 }`
  - `func createArena(path string, slots int, slotBytes int64) (*arena, error)` (server: truncates + mmaps + writes header)
  - `func openArena(path string, slots int, slotBytes int64) (*arena, error)` (client: mmaps existing + validates header)
  - `func (a *arena) writeSlot(i int, payload []byte) error` (writes `[u32 len][payload]`; errors if `len(payload) > slotBytes`)
  - `func (a *arena) readSlot(i int) ([]byte, error)` (reads len, bounds-checks ≤ slotBytes, returns a COPY)
  - `func (a *arena) Close() error`
  - `func mmapFile(f *os.File, size int) ([]byte, io.Closer, error)` (OS-specific; in arena_unix.go / arena_windows.go)

- [ ] **Step 1: Write the failing test**

Create `transport/arena_test.go`:
```go
package transport

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestArenaCreateOpenRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	srv, err := createArena(path, 4, 1024)
	if err != nil {
		t.Fatalf("createArena: %v", err)
	}
	defer srv.Close()

	cli, err := openArena(path, 4, 1024)
	if err != nil {
		t.Fatalf("openArena: %v", err)
	}
	defer cli.Close()

	msg := []byte("hello arena")
	if err := srv.writeSlot(2, msg); err != nil {
		t.Fatalf("writeSlot: %v", err)
	}
	got, err := cli.readSlot(2)
	if err != nil {
		t.Fatalf("readSlot: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("slot 2 = %q, want %q", got, msg)
	}
}

func TestArenaWriteRejectsOversized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.writeSlot(0, make([]byte, 9)); err == nil {
		t.Fatal("expected error writing payload larger than slot_bytes")
	}
}

func TestArenaReadRejectsCorruptLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	// Corrupt the slot length prefix to exceed slotBytes.
	off := arenaHeaderSize
	a.buf[off] = 0xFF
	a.buf[off+1] = 0xFF
	a.buf[off+2] = 0xFF
	a.buf[off+3] = 0xFF
	if _, err := a.readSlot(0); err == nil {
		t.Fatal("expected error reading corrupt (oversized) slot length")
	}
}

func TestArenaOpenRejectsGeometryMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 4, 1024)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if _, err := openArena(path, 8, 1024); err == nil {
		t.Fatal("expected error: slot count mismatch vs header")
	}
}

func TestArenaSlotIndexBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 2, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.writeSlot(2, []byte("x")); err == nil {
		t.Fatal("expected error: slot index out of range")
	}
	if _, err := a.readSlot(-1); err == nil {
		t.Fatal("expected error: negative slot index")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./transport/ -run TestArena -v`
Expected: FAIL — `undefined: createArena`.

- [ ] **Step 3: Implement the portable arena**

Create `transport/arena.go`:
```go
package transport

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

const (
	arenaMagic      = "PFSM"
	arenaVersion    = 1
	arenaHeaderSize = 32 // magic(4) + version(4) + slots(4) + pad(4) + slotBytes(8) + reserved(8)
)

func slotStride(slotBytes int64) int64 { return 4 + slotBytes }
func arenaSize(slots int, slotBytes int64) int64 {
	return arenaHeaderSize + int64(slots)*slotStride(slotBytes)
}

type arena struct {
	buf       []byte
	closer    io.Closer
	slots     int
	slotBytes int64
}

func createArena(path string, slots int, slotBytes int64) (*arena, error) {
	if slots <= 0 || slotBytes <= 0 {
		return nil, fmt.Errorf("arena: bad geometry slots=%d slotBytes=%d", slots, slotBytes)
	}
	size := arenaSize(slots, slotBytes)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("arena: open: %w", err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		return nil, fmt.Errorf("arena: truncate: %w", err)
	}
	buf, closer, err := mmapFile(f, int(size))
	if err != nil {
		return nil, err
	}
	a := &arena{buf: buf, closer: closer, slots: slots, slotBytes: slotBytes}
	copy(a.buf[0:4], arenaMagic)
	binary.LittleEndian.PutUint32(a.buf[4:8], arenaVersion)
	binary.LittleEndian.PutUint32(a.buf[8:12], uint32(slots))
	binary.LittleEndian.PutUint64(a.buf[16:24], uint64(slotBytes))
	return a, nil
}

func openArena(path string, slots int, slotBytes int64) (*arena, error) {
	size := arenaSize(slots, slotBytes)
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("arena: open: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("arena: stat: %w", err)
	}
	if info.Size() < size {
		return nil, fmt.Errorf("arena: file too small: %d < %d", info.Size(), size)
	}
	buf, closer, err := mmapFile(f, int(size))
	if err != nil {
		return nil, err
	}
	a := &arena{buf: buf, closer: closer, slots: slots, slotBytes: slotBytes}
	if string(a.buf[0:4]) != arenaMagic {
		a.Close()
		return nil, fmt.Errorf("arena: bad magic")
	}
	if v := binary.LittleEndian.Uint32(a.buf[4:8]); v != arenaVersion {
		a.Close()
		return nil, fmt.Errorf("arena: version %d unsupported", v)
	}
	if s := binary.LittleEndian.Uint32(a.buf[8:12]); int(s) != slots {
		a.Close()
		return nil, fmt.Errorf("arena: slot count mismatch %d != %d", s, slots)
	}
	if sb := binary.LittleEndian.Uint64(a.buf[16:24]); int64(sb) != slotBytes {
		a.Close()
		return nil, fmt.Errorf("arena: slot size mismatch %d != %d", sb, slotBytes)
	}
	return a, nil
}

func (a *arena) slotOffset(i int) (int64, error) {
	if i < 0 || i >= a.slots {
		return 0, fmt.Errorf("arena: slot index %d out of range [0,%d)", i, a.slots)
	}
	return arenaHeaderSize + int64(i)*slotStride(a.slotBytes), nil
}

func (a *arena) writeSlot(i int, payload []byte) error {
	if int64(len(payload)) > a.slotBytes {
		return fmt.Errorf("arena: payload %d exceeds slot_bytes %d", len(payload), a.slotBytes)
	}
	off, err := a.slotOffset(i)
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(a.buf[off:off+4], uint32(len(payload)))
	copy(a.buf[off+4:off+4+int64(len(payload))], payload)
	return nil
}

func (a *arena) readSlot(i int) ([]byte, error) {
	off, err := a.slotOffset(i)
	if err != nil {
		return nil, err
	}
	n := int64(binary.LittleEndian.Uint32(a.buf[off : off+4]))
	if n > a.slotBytes {
		return nil, fmt.Errorf("arena: slot %d declares len %d > slot_bytes %d", i, n, a.slotBytes)
	}
	out := make([]byte, n) // copy out of shared memory
	copy(out, a.buf[off+4:off+4+n])
	return out, nil
}

func (a *arena) Close() error {
	if a.closer != nil {
		return a.closer.Close()
	}
	return nil
}
```

Create `transport/arena_unix.go`:
```go
//go:build !windows

package transport

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

type unixMapping []byte

func (m unixMapping) Close() error { return unix.Munmap([]byte(m)) }

func mmapFile(f *os.File, size int) ([]byte, io.Closer, error) {
	b, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("arena: mmap: %w", err)
	}
	return b, unixMapping(b), nil
}
```

Create `transport/arena_windows.go`:
```go
//go:build windows

package transport

import (
	"fmt"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

type winMapping struct {
	addr   uintptr
	handle windows.Handle
}

func (m *winMapping) Close() error {
	_ = windows.UnmapViewOfFile(m.addr)
	return windows.CloseHandle(m.handle)
}

func mmapFile(f *os.File, size int) ([]byte, io.Closer, error) {
	h, err := windows.CreateFileMapping(windows.Handle(f.Fd()), nil, windows.PAGE_READWRITE, 0, uint32(size), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("arena: CreateFileMapping: %w", err)
	}
	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, uintptr(size))
	if err != nil {
		windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("arena: MapViewOfFile: %w", err)
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(addr)), size)
	return buf, &winMapping{addr: addr, handle: h}, nil
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./transport/ -run TestArena -v`
Expected: PASS.

- [ ] **Step 5: Cross-compile check the Windows path**

Run: `GOOS=windows GOARCH=amd64 go build ./transport/... && GOOS=darwin GOARCH=arm64 go build ./transport/...`
Expected: both build clean.

- [ ] **Step 6: Commit**

```bash
git add transport/arena.go transport/arena_unix.go transport/arena_windows.go transport/arena_test.go
git commit -m "feat(transport): cross-platform mmap arena with bounds checks"
```

---

### Task 6: Control-channel frames (handshake + signal)

**Files:**
- Create: `transport/control.go`
- Test: `transport/control_test.go`

**Interfaces:**
- Produces (package `transport`, unexported):
  - `const ctlVersion = 1`
  - status bytes: `ackOK=0`, `ackUnauthorized=1`, `ackVersionMismatch=2`
  - signal bytes: `sigRequest=1` (client→server), `sigOK=0`, `sigErr=1` (server→client reply, first byte)
  - `func writeHello(w io.Writer, token string) error` / `func readHello(r io.Reader) (version int, token string, err error)`
  - `func writeAck(w io.Writer, status byte, slot int, arenaPath string) error` / `func readAck(r io.Reader) (status byte, slot int, arenaPath string, err error)`
  - `func writeSignal(w io.Writer, b byte) error` / `func readSignal(r io.Reader) (byte, error)`
  - All readers bounds-check declared string lengths against a fixed `maxCtlString = 4096`.

- [ ] **Step 1: Write the failing test**

Create `transport/control_test.go`:
```go
package transport

import (
	"bytes"
	"testing"
)

func TestHelloRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeHello(&buf, "sekret"); err != nil {
		t.Fatal(err)
	}
	v, tok, err := readHello(&buf)
	if err != nil || v != ctlVersion || tok != "sekret" {
		t.Fatalf("hello=(%d,%q,%v)", v, tok, err)
	}
}

func TestAckRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeAck(&buf, ackOK, 3, "/tmp/arena"); err != nil {
		t.Fatal(err)
	}
	st, slot, path, err := readAck(&buf)
	if err != nil || st != ackOK || slot != 3 || path != "/tmp/arena" {
		t.Fatalf("ack=(%d,%d,%q,%v)", st, slot, path, err)
	}
}

func TestSignalRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeSignal(&buf, sigRequest); err != nil {
		t.Fatal(err)
	}
	b, err := readSignal(&buf)
	if err != nil || b != sigRequest {
		t.Fatalf("signal=(%d,%v)", b, err)
	}
}

func TestReadHelloRejectsOversizedToken(t *testing.T) {
	// version(1) + u16 len says 5000 (> maxCtlString) but no bytes follow.
	buf := bytes.NewBuffer([]byte{ctlVersion, 0x13, 0x88})
	if _, _, err := readHello(buf); err == nil {
		t.Fatal("expected error for oversized token length")
	}
}

func TestReadHelloTruncated(t *testing.T) {
	if _, _, err := readHello(bytes.NewBuffer(nil)); err == nil {
		t.Fatal("expected error on empty/truncated hello")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./transport/ -run 'Hello|Ack|Signal' -v`
Expected: FAIL — `undefined: writeHello`.

- [ ] **Step 3: Implement the control codec**

Create `transport/control.go`:
```go
package transport

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	ctlVersion   = 1
	maxCtlString = 4096

	ackOK              byte = 0
	ackUnauthorized    byte = 1
	ackVersionMismatch byte = 2

	sigRequest byte = 1
	sigOK      byte = 0
	sigErr     byte = 1
)

func writeStr(w io.Writer, s string) error {
	if len(s) > maxCtlString {
		return fmt.Errorf("control: string too long (%d)", len(s))
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(s)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := io.WriteString(w, s)
	return err
}

func readStr(r io.Reader) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > maxCtlString {
		return "", fmt.Errorf("control: string length %d exceeds max", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

func writeHello(w io.Writer, token string) error {
	if _, err := w.Write([]byte{ctlVersion}); err != nil {
		return err
	}
	return writeStr(w, token)
}

func readHello(r io.Reader) (int, string, error) {
	var v [1]byte
	if _, err := io.ReadFull(r, v[:]); err != nil {
		return 0, "", err
	}
	tok, err := readStr(r)
	if err != nil {
		return 0, "", err
	}
	return int(v[0]), tok, nil
}

func writeAck(w io.Writer, status byte, slot int, arenaPath string) error {
	var hdr [5]byte
	hdr[0] = status
	binary.BigEndian.PutUint32(hdr[1:], uint32(slot))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	return writeStr(w, arenaPath)
}

func readAck(r io.Reader) (byte, int, string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, "", err
	}
	path, err := readStr(r)
	if err != nil {
		return 0, 0, "", err
	}
	return hdr[0], int(binary.BigEndian.Uint32(hdr[1:])), path, nil
}

func writeSignal(w io.Writer, b byte) error {
	_, err := w.Write([]byte{b})
	return err
}

func readSignal(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./transport/ -run 'Hello|Ack|Signal' -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add transport/control.go transport/control_test.go
git commit -m "feat(transport): UDS control-channel frames (handshake + signal)"
```

---

### Task 7: shared_memory server

**Files:**
- Create: `transport/shm_server.go`
- Modify: `transport/stubs.go` (remove `serveSHM` stub)
- Test: covered by the integration test in Task 8.

**Interfaces:**
- Consumes: `arena` (Task 5), control codec (Task 6), `convert` (Task 2), `Evaluator` (Task 4), `config.SharedMemoryConfig`.
- Produces: `func serveSHM(cfg config.SharedMemoryConfig, e Evaluator) (Server, error)` and unexported `type shmServer`.

- [ ] **Step 1: Remove the serveSHM stub**

In `transport/stubs.go` delete the `serveSHM` function (leave the other three stubs).

- [ ] **Step 2: Implement the server**

Create `transport/shm_server.go`:
```go
package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/promptfence/s0/config"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/protobuf/proto"
)

type shmServer struct {
	ln       net.Listener
	arena    *arena
	eval     Evaluator
	token    string
	arenaFP  string
	nextSlot chan int
	wg       sync.WaitGroup
	closing  chan struct{}
}

func serveSHM(cfg config.SharedMemoryConfig, e Evaluator) (Server, error) {
	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath) // clear a stale socket
	ln, err := net.Listen(network, sockPath)
	if err != nil {
		return nil, fmt.Errorf("shm: listen: %w", err)
	}
	ar, err := createArena(cfg.ArenaPath, cfg.Slots, cfg.SlotBytes)
	if err != nil {
		ln.Close()
		return nil, err
	}
	s := &shmServer{
		ln: ln, arena: ar, eval: e, arenaFP: cfg.ArenaPath,
		token:    os.Getenv(cfg.AuthTokenEnv),
		nextSlot: make(chan int, cfg.Slots),
		closing:  make(chan struct{}),
	}
	for i := 0; i < cfg.Slots; i++ {
		s.nextSlot <- i
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *shmServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closing:
				return
			default:
				return // listener closed
			}
		}
		s.wg.Add(1)
		go s.handle(conn)
	}
}

func (s *shmServer) handle(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()

	_, token, err := readHello(conn)
	if err != nil {
		return
	}
	if s.token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
		_ = writeAck(conn, ackUnauthorized, 0, "")
		return
	}
	var slot int
	select {
	case slot = <-s.nextSlot:
	case <-s.closing:
		return
	}
	defer func() { s.nextSlot <- slot }()

	if err := writeAck(conn, ackOK, slot, s.arenaFP); err != nil {
		return
	}
	for {
		sig, err := readSignal(conn)
		if err != nil || sig != sigRequest {
			return
		}
		reqBytes, err := s.arena.readSlot(slot)
		if err != nil {
			_ = writeSignal(conn, sigErr)
			return
		}
		var p pb.InterceptRequest
		if err := proto.Unmarshal(reqBytes, &p); err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		v, err := s.eval.Evaluate(context.Background(), reqFromProto(&p))
		if err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		out, err := proto.Marshal(verdictToProto(v))
		if err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		if err := s.arena.writeSlot(slot, out); err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		if err := writeSignal(conn, sigOK); err != nil {
			return
		}
	}
}

func (s *shmServer) Close() error {
	close(s.closing)
	err := s.ln.Close()
	s.wg.Wait()
	s.arena.Close()
	_ = os.Remove(s.arenaFP)
	return err
}
```

- [ ] **Step 3: Verify build**

Run: `go build ./transport/...`
Expected: builds clean (server is exercised by Task 8's test).

- [ ] **Step 4: Commit**

```bash
git add transport/shm_server.go transport/stubs.go
git commit -m "feat(transport): shared_memory server (arena + UDS control loop)"
```

---

### Task 8: shared_memory client + integration test

**Files:**
- Create: `transport/shm_client.go`
- Modify: `transport/stubs.go` (remove `newSHMClient` stub)
- Test: `transport/shm_integration_test.go`

**Interfaces:**
- Consumes: `arena`, control codec, `convert`, `config.SharedMemoryConfig`.
- Produces: `func newSHMClient(cfg config.SharedMemoryConfig) (Client, error)`; `Evaluate` and `Close` on the concrete `*shmClient`.

- [ ] **Step 1: Write the failing integration test**

Create `transport/shm_integration_test.go`:
```go
package transport

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// fakeEval returns a canned verdict keyed off the body, with no real detection.
type fakeEval struct{}

func (fakeEval) Evaluate(_ context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	switch {
	case strings.Contains(string(ir.Body), "BLOCK"):
		return model.Verdict{Action: model.ActionBlock, Reason: "blocked"}, nil
	case strings.Contains(string(ir.Body), "secret"):
		return model.Verdict{Action: model.ActionRedact, Reason: "redact",
			Redactions: []model.Redaction{{Span: model.Span{Offset: 0, Len: 6}, Replacement: []byte("X")}}}, nil
	default:
		return model.Verdict{Action: model.ActionAllow}, nil
	}
}

func shmTestConfig(t *testing.T) config.SharedMemoryConfig {
	dir := t.TempDir()
	return config.SharedMemoryConfig{
		ControlSocket: "unix://" + filepath.Join(dir, "ctl.sock"),
		ArenaPath:     filepath.Join(dir, "arena"),
		Slots:         4, SlotBytes: 1 << 20,
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
}

func TestSHMEndToEnd(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	allow, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || allow.Action != model.ActionAllow {
		t.Fatalf("allow: %+v err=%v", allow, err)
	}
	red, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")})
	if err != nil || red.Action != model.ActionRedact || len(red.Redactions) != 1 {
		t.Fatalf("redact: %+v err=%v", red, err)
	}
	blk, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("BLOCK me")})
	if err != nil || blk.Action != model.ActionBlock {
		t.Fatalf("block: %+v err=%v", blk, err)
	}
}

func TestSHMConcurrent(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
			if err != nil || v.Action != model.ActionAllow {
				t.Errorf("concurrent eval: %+v err=%v", v, err)
			}
		}()
	}
	wg.Wait()
}

func TestSHMClientDialFailure(t *testing.T) {
	cfg := shmTestConfig(t) // no server listening
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected dial failure when no server is up")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./transport/ -run TestSHM -v`
Expected: FAIL — `undefined: newSHMClient`.

- [ ] **Step 3: Remove the newSHMClient stub**

In `transport/stubs.go` delete the `newSHMClient` function.

- [ ] **Step 4: Implement the client**

Create `transport/shm_client.go`:
```go
package transport

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/protobuf/proto"
)

type shmConn struct {
	conn net.Conn
	slot int
}

type shmClient struct {
	arena       *arena
	pool        chan *shmConn
	all         []*shmConn
	callTimeout time.Duration
	closeOnce   sync.Once
}

func newSHMClient(cfg config.SharedMemoryConfig) (Client, error) {
	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		return nil, err
	}
	token := ""
	if cfg.AuthTokenEnv != "" {
		token = getenv(cfg.AuthTokenEnv)
	}
	c := &shmClient{
		pool:        make(chan *shmConn, cfg.Slots),
		callTimeout: cfg.CallTimeout(),
	}
	dialer := net.Dialer{Timeout: cfg.DialTimeout()}
	var arenaPath string
	for i := 0; i < cfg.Slots; i++ {
		conn, err := dialer.Dial(network, sockPath)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("shm: dial: %w", err)
		}
		if err := writeHello(conn, token); err != nil {
			conn.Close()
			c.Close()
			return nil, err
		}
		status, slot, path, err := readAck(conn)
		if err != nil {
			conn.Close()
			c.Close()
			return nil, err
		}
		if status != ackOK {
			conn.Close()
			c.Close()
			return nil, fmt.Errorf("shm: handshake rejected (status %d)", status)
		}
		arenaPath = path
		sc := &shmConn{conn: conn, slot: slot}
		c.all = append(c.all, sc)
		c.pool <- sc
	}
	ar, err := openArena(arenaPath, cfg.Slots, cfg.SlotBytes)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.arena = ar
	return c, nil
}

func (c *shmClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	var sc *shmConn
	select {
	case sc = <-c.pool:
	case <-ctx.Done():
		return model.Verdict{}, ctx.Err()
	}
	defer func() { c.pool <- sc }()

	if c.callTimeout > 0 {
		_ = sc.conn.SetDeadline(time.Now().Add(c.callTimeout))
		defer sc.conn.SetDeadline(time.Time{})
	}
	reqBytes, err := proto.Marshal(reqToProto(ir))
	if err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	if err := c.arena.writeSlot(sc.slot, reqBytes); err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	if err := writeSignal(sc.conn, sigRequest); err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	reply, err := readSignal(sc.conn)
	if err != nil || reply != sigOK {
		return model.Verdict{}, ErrEvaluate
	}
	respBytes, err := c.arena.readSlot(sc.slot)
	if err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	var pv pb.Verdict
	if err := proto.Unmarshal(respBytes, &pv); err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	return verdictFromProto(&pv), nil
}

func (c *shmClient) Close() error {
	c.closeOnce.Do(func() {
		for _, sc := range c.all {
			sc.conn.Close()
		}
		if c.arena != nil {
			c.arena.Close()
		}
	})
	return nil
}
```
Add a tiny indirection so auth-token env reads are testable — create `transport/env.go`:
```go
package transport

import "os"

// getenv is a var so tests can stub it.
var getenv = os.Getenv
```

- [ ] **Step 5: Run tests to verify they pass (with race)**

Run: `go test ./transport/ -run TestSHM -race -v`
Expected: PASS (end-to-end, concurrent, dial-failure).

- [ ] **Step 6: Commit**

```bash
git add transport/shm_client.go transport/env.go transport/shm_integration_test.go transport/stubs.go
git commit -m "feat(transport): shared_memory client + end-to-end and concurrency tests"
```

---

### Task 9: gRPC server

**Files:**
- Create: `transport/grpc_server.go`
- Modify: `transport/stubs.go` (remove `serveGRPC` stub)
- Test: covered by Task 10's integration test.

**Interfaces:**
- Consumes: `pb` (Task 1), `convert`, `Evaluator`, `config.GRPCConfig`.
- Produces: `func serveGRPC(cfg config.GRPCConfig, e Evaluator) (Server, error)`; unexported `type grpcServer` embedding `pb.UnimplementedS1Server`.

- [ ] **Step 1: Remove the serveGRPC stub**

In `transport/stubs.go` delete the `serveGRPC` function.

- [ ] **Step 2: Implement the gRPC server**

Create `transport/grpc_server.go`:
```go
package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"

	"github.com/promptfence/s0/config"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type grpcServer struct {
	pb.UnimplementedS1Server
	eval  Evaluator
	token string
	gs    *grpc.Server
	ln    net.Listener
}

func serveGRPC(cfg config.GRPCConfig, e Evaluator) (Server, error) {
	network, address, err := config.ParseAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	if network == "unix" {
		_ = os.Remove(address)
	}
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, fmt.Errorf("grpc: listen: %w", err)
	}
	srv := &grpcServer{eval: e, token: os.Getenv(cfg.AuthTokenEnv), ln: ln}
	var opts []grpc.ServerOption
	opts = append(opts, grpc.UnaryInterceptor(srv.authInterceptor))
	if cfg.TLS.Enabled {
		creds, err := serverTLS(cfg.TLS)
		if err != nil {
			ln.Close()
			return nil, err
		}
		opts = append(opts, grpc.Creds(creds))
	}
	srv.gs = grpc.NewServer(opts...)
	pb.RegisterS1Server(srv.gs, srv)
	go func() { _ = srv.gs.Serve(ln) }()
	return srv, nil
}

func (s *grpcServer) authInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if s.token == "" {
		return handler(ctx, req)
	}
	md, _ := metadata.FromIncomingContext(ctx)
	got := ""
	if vals := md.Get("authorization"); len(vals) > 0 {
		got = vals[0]
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
		return nil, status.Error(codes.Unauthenticated, "unauthorized")
	}
	return handler(ctx, req)
}

func (s *grpcServer) Evaluate(ctx context.Context, p *pb.InterceptRequest) (*pb.Verdict, error) {
	v, err := s.eval.Evaluate(ctx, reqFromProto(p))
	if err != nil {
		return nil, status.Error(codes.Internal, "evaluate failed")
	}
	return verdictToProto(v), nil
}

func (s *grpcServer) Close() error {
	s.gs.GracefulStop()
	return nil
}

func serverTLS(c config.TLSConfig) (credentials.TransportCredentials, error) {
	cert, err := tlsLoadKeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	return credentials.NewServerTLSFromCertAndPool(cert)
}
```
Add TLS helpers shared by client/server — create `transport/tls.go`:
```go
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"google.golang.org/grpc/credentials"
)

func tlsLoadKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, fmt.Errorf("grpc: server tls requires cert_file and key_file")
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}

// credentials.NewServerTLSFromCertAndPool is a thin wrapper we own so the server
// file stays declarative.
func newServerCreds(cert tls.Certificate) credentials.TransportCredentials {
	return credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
}

func clientCreds(c interface {
	GetServerName() string
	GetCAFile() string
	GetInsecureSkipVerify() bool
	GetCertFile() string
	GetKeyFile() string
}) (credentials.TransportCredentials, error) {
	cfg := &tls.Config{ServerName: c.GetServerName(), InsecureSkipVerify: c.GetInsecureSkipVerify(), MinVersion: tls.VersionTLS12}
	if ca := c.GetCAFile(); ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("grpc: bad CA file %q", ca)
		}
		cfg.RootCAs = pool
	}
	if c.GetCertFile() != "" {
		cert, err := tlsLoadKeyPair(c.GetCertFile(), c.GetKeyFile())
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return credentials.NewTLS(cfg), nil
}
```
Replace the `serverTLS` body in grpc_server.go to use `newServerCreds`:
```go
func serverTLS(c config.TLSConfig) (credentials.TransportCredentials, error) {
	cert, err := tlsLoadKeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	return newServerCreds(cert), nil
}
```
Note: the `clientCreds` accessor-interface avoids importing `config` into `tls.go`; the client (Task 10) passes a small adapter. Alternatively pass `config.TLSConfig` directly — if simpler, change `clientCreds` to take `config.TLSConfig` and read fields directly. Prefer the direct `config.TLSConfig` form:
```go
func clientCreds(c config.TLSConfig) (credentials.TransportCredentials, error) { /* same body using c.ServerName etc. */ }
```
and add `import "github.com/promptfence/s0/config"` to tls.go.

- [ ] **Step 3: Verify build**

Run: `go build ./transport/...`
Expected: builds clean.

- [ ] **Step 4: Commit**

```bash
git add transport/grpc_server.go transport/tls.go transport/stubs.go
git commit -m "feat(transport): gRPC server with auth interceptor + TLS"
```

---

### Task 10: gRPC client + integration tests (UDS + TLS)

**Files:**
- Create: `transport/grpc_client.go`
- Delete: `transport/stubs.go` (last stub removed → file empty)
- Test: `transport/grpc_integration_test.go`
- Test helper: `transport/testcerts_test.go` (generates a self-signed cert in-memory)

**Interfaces:**
- Consumes: `pb`, `convert`, `config.GRPCConfig`, `tls.go` helpers.
- Produces: `func newGRPCClient(cfg config.GRPCConfig) (Client, error)`; `Evaluate`/`Close` on `*grpcClient`.

- [ ] **Step 1: Write the failing integration test + cert helper**

Create `transport/testcerts_test.go`:
```go
package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeSelfSigned writes cert.pem + key.pem for "localhost"/127.0.0.1 and returns their paths.
func writeSelfSigned(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	certOut, _ := os.Create(certFile)
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	certOut.Close()
	kb, _ := x509.MarshalECPrivateKey(key)
	keyOut, _ := os.Create(keyFile)
	pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	keyOut.Close()
	return certFile, keyFile
}
```

Create `transport/grpc_integration_test.go`:
```go
package transport

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

func TestGRPCEndToEndUnix(t *testing.T) {
	cfg := config.GRPCConfig{
		Address:       "unix://" + filepath.Join(t.TempDir(), "s1.sock"),
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
	srv, err := serveGRPC(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveGRPC: %v", err)
	}
	defer srv.Close()

	cli, err := newGRPCClient(cfg)
	if err != nil {
		t.Fatalf("newGRPCClient: %v", err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")})
	if err != nil || v.Action != model.ActionRedact {
		t.Fatalf("redact: %+v err=%v", v, err)
	}
}

func TestGRPCTLSRoundTrip(t *testing.T) {
	cert, key := writeSelfSigned(t)
	addr := "tcp://127.0.0.1:0" // :0 → OS-assigned; server rewrites; see note
	_ = addr
	// Use an explicit loopback port via listener pre-bind is out of scope here;
	// serveGRPC listens on the configured address. Use a fixed high port.
	cfg := config.GRPCConfig{
		Address:       "tcp://127.0.0.1:18443",
		AuthTokenEnv:  "",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
		TLS: config.TLSConfig{Enabled: true, ServerName: "localhost", CAFile: cert, CertFile: cert, KeyFile: key},
	}
	srv, err := serveGRPC(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveGRPC tls: %v", err)
	}
	defer srv.Close()

	cli, err := newGRPCClient(cfg)
	if err != nil {
		t.Fatalf("newGRPCClient tls: %v", err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || v.Action != model.ActionAllow {
		t.Fatalf("tls allow: %+v err=%v", v, err)
	}
}

func TestGRPCAuthTokenRejected(t *testing.T) {
	t.Setenv("PF_TOK", "right-token")
	cfg := config.GRPCConfig{
		Address:       "unix://" + filepath.Join(t.TempDir(), "s1.sock"),
		AuthTokenEnv:  "PF_TOK",
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
	srv, err := serveGRPC(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Client sends the WRONG token by pointing at a different env var value.
	getenvOrig := getenv
	getenv = func(string) string { return "wrong-token" }
	defer func() { getenv = getenvOrig }()

	cli, err := newGRPCClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hi")}); err == nil {
		t.Fatal("expected unauthenticated error")
	}
}
```
Note: for the TLS test, the CA is the self-signed cert itself (server cert == CA), so `CAFile: cert` trusts it. If port 18443 is unavailable in CI, change to another fixed loopback port.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./transport/ -run TestGRPC -v`
Expected: FAIL — `undefined: newGRPCClient`.

- [ ] **Step 3: Remove the last stub and implement the client**

Delete `transport/stubs.go` (the `newGRPCClient` stub was its last entry).

Create `transport/grpc_client.go`:
```go
package transport

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
)

type grpcClient struct {
	conn        *grpc.ClientConn
	stub        pb.S1Client
	token       string
	callTimeout time.Duration
}

func newGRPCClient(cfg config.GRPCConfig) (Client, error) {
	network, address, err := config.ParseAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	var opts []grpc.DialOption
	if cfg.TLS.Enabled {
		creds, err := clientCreds(cfg.TLS)
		if err != nil {
			return nil, err
		}
		opts = append(opts, grpc.WithTransportCredentials(creds))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	if network == "unix" {
		opts = append(opts, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", addr)
		}))
	}
	if cfg.Keepalive() > 0 {
		opts = append(opts, grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: cfg.Keepalive(), PermitWithoutStream: true}))
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.DialTimeout())
	defer cancel()
	conn, err := grpc.DialContext(ctx, address, append(opts, grpc.WithBlock())...)
	if err != nil {
		return nil, fmt.Errorf("grpc: dial: %w", err)
	}
	token := ""
	if cfg.AuthTokenEnv != "" {
		token = getenv(cfg.AuthTokenEnv)
	}
	return &grpcClient{conn: conn, stub: pb.NewS1Client(conn), token: token, callTimeout: cfg.CallTimeout()}, nil
}

func (c *grpcClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	if c.callTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.callTimeout)
		defer cancel()
	}
	if c.token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", c.token)
	}
	pv, err := c.stub.Evaluate(ctx, reqToProto(ir))
	if err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	return verdictFromProto(pv), nil
}

func (c *grpcClient) Close() error { return c.conn.Close() }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./transport/ -run TestGRPC -race -v`
Expected: PASS (unix, TLS, auth-reject).

- [ ] **Step 5: Full transport package test + coverage**

Run: `go test ./transport/ -race -cover`
Expected: PASS; note the coverage %. If below 95%, add corner-case tests (see Task 13).

- [ ] **Step 6: Commit**

```bash
git add transport/grpc_client.go transport/grpc_integration_test.go transport/testcerts_test.go
git rm transport/stubs.go
git commit -m "feat(transport): gRPC client (UDS + TLS + auth) and integration tests"
```

---

### Task 11: cmd/s1 host process

**Files:**
- Create: `cmd/s1/main.go`
- Test: `cmd/s1/main_test.go`

**Interfaces:**
- Consumes: `config.Load`, `transport.Serve`, `engine.NewStub`, `internal/logger`.
- Produces: `func run(cfgPath string, logCfg logger.Config, stop <-chan os.Signal) error` (testable) and `main`.

- [ ] **Step 1: Write the failing test**

Create `cmd/s1/main_test.go`:
```go
package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestRunServesAndShutsDown(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pf.yaml")
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n" +
		"    control_socket: \"unix://" + filepath.Join(dir, "ctl.sock") + "\"\n" +
		"    arena_path: \"" + filepath.Join(dir, "arena") + "\"\n" +
		"    slots: 2\n    slot_bytes: 1048576\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- run(cfgPath, defaultLogConfig(), stop) }()

	// give it a moment to bind, then signal shutdown
	time.Sleep(200 * time.Millisecond)
	stop <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not shut down")
	}
}

func TestRunBadConfig(t *testing.T) {
	if err := run(filepath.Join(t.TempDir(), "nope.yaml"), defaultLogConfig(), make(chan os.Signal, 1)); err == nil {
		t.Fatal("expected error for missing config")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./cmd/s1/ -v`
Expected: FAIL — `undefined: run`.

- [ ] **Step 3: Implement the host**

Create `cmd/s1/main.go`:
```go
// Command s1 hosts the throwaway stub engine behind the configured S0<->S1
// transport (shared_memory or grpc), so the gateway can reach it across a real
// process boundary. It replaces nothing in S0's decision logic.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/transport"
	"go.uber.org/zap"
)

func main() {
	cfgPath := flag.String("config", "promptfence.yaml", "path to promptfence.yaml")
	logCfg := logger.BindFlags(flag.CommandLine)
	flag.Parse()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	if err := run(*cfgPath, *logCfg, stop); err != nil {
		fmt.Fprintln(os.Stderr, "s1:", err)
		os.Exit(1)
	}
}

func run(cfgPath string, logCfg logger.Config, stop <-chan os.Signal) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log, err := logger.New(logCfg)
	if err != nil {
		return err
	}
	defer log.Sync()

	srv, err := transport.Serve(cfg.Transport, engine.NewStub())
	if err != nil {
		return err
	}
	log.Info("s1: serving", zap.String("mode", cfg.Transport.Mode))
	<-stop
	log.Info("s1: shutting down")
	return srv.Close()
}
```
Note: `logger.BindFlags`, `logger.Config`, `logger.New`, and `defaultLogConfig()` must match the existing logger package API. Inspect `internal/logger` and adapt names; if the logger exposes different constructors, use them and add a local `defaultLogConfig()` test helper in `main_test.go` returning a minimal `logger.Config` (e.g. level=info, format=console, no file).

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./cmd/s1/ -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cmd/s1/main.go cmd/s1/main_test.go
git commit -m "feat(cmd/s1): S1 host process over the configurable transport"
```

---

### Task 12: cmd/demo — real two-process end-to-end

**Files:**
- Modify: `cmd/demo/main.go`
- Test: `cmd/demo/main_test.go`

**Interfaces:**
- Consumes: `config`, `transport.NewClient`, `gateway.New`, `engine` (via cmd/s1 child), spawns `cmd/s1`.

- [ ] **Step 1: Update the demo to spawn cmd/s1 and use transport.NewClient**

Rewrite `cmd/demo/main.go` `run(...)` wiring section. Replace the direct `engine.NewStub()` wiring with:
```go
	// Temp transport config: shared_memory over a temp arena + control socket.
	dir, err := os.MkdirTemp("", "pf-demo")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	sock := "unix://" + filepath.Join(dir, "ctl.sock")
	arena := filepath.Join(dir, "arena")

	cfg := config.Config{
		Gateway: config.GatewayConfig{Listen: "127.0.0.1:0", Upstream: upstream.URL, MaxBodyBytes: 1 << 20},
		Transport: config.TransportConfig{
			Mode: config.ModeSharedMemory,
			SharedMemory: config.SharedMemoryConfig{
				ControlSocket: sock, ArenaPath: arena, Slots: 4, SlotBytes: 1 << 20,
				DialTimeoutMS: 1000, CallTimeoutMS: 2000,
			},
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
```
Add helpers to `cmd/demo/main.go`:
```go
func startS1(cfgPath string) (*exec.Cmd, error) {
	// `go run ./cmd/s1` keeps the demo build-tool-only (no prebuilt binary needed).
	cmd := exec.Command("go", "run", "github.com/promptfence/s0/cmd/s1", "-config", cfgPath, "-log-level", "error")
	cmd.Stderr = os.Stderr
	return cmd, cmd.Start()
}

func stopS1(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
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
```
Update imports: add `os`, `os/exec`, `path/filepath`, `syscall`, `time`, `gopkg.in/yaml.v3`, `github.com/promptfence/s0/transport`; remove the now-unused direct `engine` import.
Note: `-log-level error` requires cmd/s1 to accept that flag (Task 11). The `config.Config` yaml tags already exist, so `yaml.Marshal` produces a loadable file.

- [ ] **Step 2: Update the demo test**

Rewrite `cmd/demo/main_test.go`:
```go
package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestDemoRunsAcrossProcesses runs the full demo, which spawns cmd/s1 as a child.
// It is slow (compiles+runs the child via `go run`) so it is gated on -short.
func TestDemoRunsAcrossProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping process-spawning demo test in -short mode")
	}
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatalf("run: %v", err)
	}
	s := out.String()
	for _, want := range []string{"ALLOW", "WARN", "REDACT", "BLOCK", "[REDACTED]", "upstream never contacted"} {
		if !strings.Contains(s, want) {
			t.Errorf("demo output missing %q\n---\n%s", want, s)
		}
	}
	if strings.Contains(s, "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123") {
		t.Error("secret leaked to upstream in demo output")
	}
}
```

- [ ] **Step 3: Run the demo test**

Run: `go test ./cmd/demo/ -run TestDemoRunsAcrossProcesses -v`
Expected: PASS (spawns cmd/s1, drives four samples). If it fails on socket timing, raise `waitForSocket` timeout.

- [ ] **Step 4: Run the demo by hand**

Run: `go run ./cmd/demo`
Expected: prints ALLOW/WARN/REDACT/BLOCK sections; REDACT shows `[REDACTED]`; BLOCK shows "upstream never contacted".

- [ ] **Step 5: Commit**

```bash
git add cmd/demo/main.go cmd/demo/main_test.go
git commit -m "feat(cmd/demo): real two-process demo over shared_memory transport"
```

---

### Task 13: Corner-case hardening + 95% coverage sweep

**Files:**
- Test: `transport/corner_test.go`
- Test: `config/config_test.go` (add remaining branches)

**Interfaces:** none new — tests only.

- [ ] **Step 1: Add transport corner-case tests**

Create `transport/corner_test.go`:
```go
package transport

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// errEval always fails, exercising the server's sigErr path and client fail-closed.
type errEval struct{}

func (errEval) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{}, context.DeadlineExceeded
}

func TestSHMServerEvalErrorFailsClosed(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, errEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("x")}); err == nil {
		t.Fatal("expected fail-closed error when server eval errors")
	}
}

func TestSHMClientRejectedByAuth(t *testing.T) {
	t.Setenv("PF_SHM_TOK", "right")
	cfg := shmTestConfig(t)
	cfg.AuthTokenEnv = "PF_SHM_TOK"
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	// client presents the wrong token
	getenvOrig := getenv
	getenv = func(string) string { return "wrong" }
	defer func() { getenv = getenvOrig }()
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected handshake rejection for wrong token")
	}
}

func TestArenaOpenMissingFile(t *testing.T) {
	if _, err := openArena(filepath.Join(t.TempDir(), "nope"), 1, 16); err == nil {
		t.Fatal("expected error opening a nonexistent arena")
	}
}

func TestControlReadStrTruncatedBody(t *testing.T) {
	// length says 3, but only 1 byte follows
	buf := bytes.NewBuffer([]byte{0x00, 0x03, 'a'})
	if _, err := readStr(buf); err == nil {
		t.Fatal("expected truncation error")
	}
}

func TestReqToProtoNilBody(t *testing.T) {
	p := reqToProto(model.InterceptRequest{})
	if len(p.Body) != 0 || len(p.PromptSpans) != 0 {
		t.Fatalf("nil body/spans should encode empty: %+v", p)
	}
}
```

- [ ] **Step 2: Add remaining config branch tests**

Append to `config/config_test.go`:
```go
func TestValidateGRPCCertWithoutKey(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: grpc\n  grpc:\n    address: \"unix:///run/s1.sock\"\n    tls:\n      cert_file: \"/x/c.pem\"\n"
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected error: cert without key")
	}
}

func TestValidateShmSlotsMustBePositive(t *testing.T) {
	body := "gateway:\n  upstream: \"http://127.0.0.1:11434\"\n" +
		"transport:\n  mode: shared_memory\n  shared_memory:\n    control_socket: \"unix:///t/s.sock\"\n    arena_path: \"/t/a\"\n    slots: 0\n    slot_bytes: 33554432\n"
	// slots:0 is replaced by default via applyDefaults, so force via direct struct instead:
	c := Config{Gateway: GatewayConfig{Upstream: "http://x", Listen: "127.0.0.1:1", MaxBodyBytes: 1},
		Transport: TransportConfig{Mode: ModeSharedMemory, SharedMemory: SharedMemoryConfig{ControlSocket: "unix:///t/s.sock", ArenaPath: "/t/a", Slots: 0, SlotBytes: 1}}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error: slots must be > 0")
	}
	_ = body
}
```

- [ ] **Step 3: Run full suite with coverage**

Run:
```bash
go test ./... -race -cover
go test ./transport/ -coverprofile=/tmp/cov.out && go tool cover -func=/tmp/cov.out | tail -1
```
Expected: all PASS; transport total ≥ 95%. For any file below target, read the `go tool cover -func` output and add a focused test for the uncovered line (e.g. `Close` double-call, geometry-mismatch open, version-mismatch ack). Repeat until ≥95%.

- [ ] **Step 4: Cross-compile all three OSes**

Run:
```bash
for os in linux darwin windows; do GOOS=$os GOARCH=amd64 go build ./... || exit 1; done
echo "cross-compile OK"
```
Expected: all three build clean.

- [ ] **Step 5: Commit**

```bash
git add transport/corner_test.go config/config_test.go
git commit -m "test(transport,config): corner cases + 95% coverage sweep"
```

---

### Task 14: Docs — reflect the two-carrier transport

**Files:**
- Modify: `promptfence.example.yaml`
- Modify: `README.md` (interception)
- Modify: `docs/gateway.md` → note it is now `docs/gateway.md` + a new `docs/transport.md`, or extend gateway.md
- Modify: repo-root `../docs/architecture.md` §9 note
- Modify: `../README.md` service map note if needed

**Interfaces:** none — docs only.

- [ ] **Step 1: Add the transport block to the example config**

In `promptfence.example.yaml`, append after the `gateway:` block:
```yaml
transport:
  mode: shared_memory                 # shared_memory (default) | grpc
  shared_memory:                      # local-only
    control_socket: "unix:///run/promptfence/s1-control.sock"
    arena_path:     "/run/promptfence/s1-arena"
    slots: 8
    slot_bytes: 16777216              # must be >= gateway.max_body_bytes + envelope
    auth_token_env: ""
    dial_timeout_ms: 2000
    call_timeout_ms: 5000
  grpc:
    address: "unix:///run/promptfence/s1.sock"   # unix:// local | tcp://host:port remote
    auth_token_env: ""
    dial_timeout_ms: 5000
    call_timeout_ms: 5000
    keepalive_ms: 30000
    tls:                              # required + auth mandatory for tcp:// remote
      enabled: false
      insecure_skip_verify: false
      server_name: ""
      ca_file: ""
      cert_file: ""
      key_file: ""
```

- [ ] **Step 2: Update interception/README.md**

Add `transport/`, `proto/`, and `cmd/s1/` rows to the package map; add a "Transports" subsection explaining `shared_memory` (default) and `grpc`, and how to run the two processes:
```sh
# terminal 1 — the S1 host
go run ./cmd/s1 -config promptfence.yaml
# terminal 2 — a gateway (or just run the self-contained demo)
go run ./cmd/demo
```
Update the doc index to add `docs/transport.md`.

- [ ] **Step 3: Write docs/transport.md**

Create `docs/transport.md` summarizing §3–§8 of the spec (modes, config, arena+UDS protocol, gRPC, fail-closed matrix). Keep it code-anchored and under ~120 lines.

- [ ] **Step 4: Update architecture note**

In `../docs/architecture.md` §9, replace the current in-process note with: S0↔S1 ships two carriers — `shared_memory` (default, mmap arena + UDS control) and `grpc` (local UDS or remote TLS/mTLS) — pointing at `interception/docs/transport.md`.

- [ ] **Step 5: Verify all links resolve + build/tests still green**

Run: `go build ./... && go test ./... -short`
Expected: green. Manually confirm the new markdown links resolve.

- [ ] **Step 6: Commit**

```bash
git add promptfence.example.yaml README.md docs/transport.md ../docs/architecture.md ../README.md
git commit -m "docs(s0): document shared_memory + grpc S0<->S1 transports"
```

---

## Self-Review Notes

- **Spec coverage:** §3 packages → Tasks 1,4–12; §5 config/validation → Task 3 (+13); §6 gRPC → Tasks 9,10; §7 shared_memory (arena/control/handshake/portability) → Tasks 5,6,7,8; §8 fail-closed → Tasks 8,10,13; §9 cmd/s1 → Task 11; §10 demo → Task 12; §11 testing + cross-OS → Tasks 8,10,13; §12 docs → Task 14. All spec sections map to a task.
- **Fail-closed:** every client error path returns `ErrEvaluate`/error → the (unchanged) gateway maps to 502.
- **Type consistency:** `Client`/`Evaluator`/`Server` defined in Task 4 and consumed by Tasks 7–12; `arena` methods (`writeSlot`/`readSlot`/`slotOffset`/`Close`) consistent between Tasks 5, 7, 8; control functions (`writeHello`/`readAck`/`writeSignal`…) consistent between Tasks 6, 7, 8; `getenv` var introduced in Task 8 and reused in Tasks 10, 13.
- **Known adaptation point:** Task 11 depends on the exact `internal/logger` API (`BindFlags`/`Config`/`New`). The implementer must inspect that package and match names; this is called out inline rather than guessed.
