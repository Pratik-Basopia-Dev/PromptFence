# S0 Capture Paths — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to
> implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Root CA/TLS-MITM, an HTTPS MITM proxy, a CLI env-injector shim, and a VS Code/Cursor
extension client — all feeding the existing S0→S1 verdict pipeline with identical
ALLOW/WARN/REDACT/BLOCK behavior.

**Architecture:** New components import and reuse `normalize`, `enforce`, `transport`, `config`,
`model`, `internal/logger` **without modifying them**. Spec:
`interception/docs/superpowers/specs/2026-09-11-s0-capture-paths-design.md`.

**Tech Stack:** Go 1.26.0, `crypto/tls`+`crypto/x509` (CA), `github.com/elazarl/goproxy v1.9.1`
(proxy), stdlib `net/http` (checksvc), TypeScript + `@vscode/test-electron`/`vitest` (extension).

## Global Constraints

- Do NOT modify `config`, `gateway`, `normalize`, `enforce`, `transport`, `engine`, `model`,
  `internal/logger`. Reuse only their exported symbols (map below).
- Go 1.26.0. Every Go package builds on `GOOS=linux|darwin|windows`. Platform code behind build tags.
- Only new Go dep: `github.com/elazarl/goproxy v1.9.1`.
- Fail-closed on every error path (read/normalize/evaluate/enforce). Never forward on error.
- Never log or return prompts/secrets/tokens/bodies/keys. Logs carry only id/target/action/host/
  size/duration/error-class.
- Proxy + checksvc listeners must be loopback-only (127.0.0.1/::1/localhost), validated.
- 90–100% meaningful coverage per new package; `-race` clean; `go vet` clean.
- Verdict source tags: proxy → `model.SourceProxy`; checksvc → `model.SourceIDE`; shim sets no source.

### Reuse map (verbatim existing signatures)

```go
// normalize
func Normalize(id string, src model.Source, target model.Target, host, path string, body []byte) (model.InterceptRequest, error)
func DetectTarget(host string) model.Target
// enforce
func RewriteBody(w io.Writer, body []byte, redactions []model.Redaction) error
func BlockResponse(target model.Target, reason string) (int, []byte)
func Notice(v model.Verdict) string
// transport
func NewClient(cfg config.TransportConfig) (Client, error)
type Client interface { Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error); io.Closer }
// config
func Load(path string) (Config, error)
// logger
func Init(cfg Config) (*Logger, error); func Nop() *Logger; func DefaultConfig() Config
// model
model.Source{LocalGateway,Proxy,IDE,CLI}; model.Target{Anthropic,OpenAI,Unknown}
model.Action{Allow,Warn,Redact,Block}; model.Verdict{Action,Redactions,Reason,Findings}; model.Redaction{Span,Replacement}
```

---

### Task 1: `mitm/ca` — Root CA + leaf cert minting

**Files:** Create `interception/mitm/ca/ca.go`, `interception/mitm/ca/ca_test.go`.

**Interfaces (Produces):**
```go
func Load(dir string) (*CA, error)
func (c *CA) LeafFor(host string) (*tls.Certificate, error)
func (c *CA) TLSConfig() *tls.Config          // GetCertificate → LeafFor(clientHello.ServerName)
func (c *CA) RootPEM() []byte
func CertPath(dir string) string              // filepath.Join(dir, "ca-cert.pem")
func KeyPath(dir string) string               // filepath.Join(dir, "ca-key.pem")
```

**Behavior:** ECDSA P-256 root + leaves. `Load`: `os.MkdirAll(dir,0700)`; if both PEM files exist,
parse+load (`tls.LoadX509KeyPair` + parse Leaf); else generate root (IsCA, pathlen 0, ~10y,
critical BasicConstraints, `crypto/rand` serial, KeyUsageCertSign|CRLSign) and persist (cert 0644,
key 0600 PKCS8). `LeafFor(host)`: normalize (strip port via `net.SplitHostPort` best-effort,
lowercase); cache lookup under RWMutex (double-checked); mint leaf (SAN = DNS or IP if
`net.ParseIP`; notBefore now-5m; notAfter now+397d; ExtKeyUsageServerAuth; serial from rand;
signed by root) → tls.Certificate with parsed Leaf; store+return. `TLSConfig`: MinVersion TLS1.2,
`GetCertificate` calling `LeafFor`.

**Tests (≥95%):** generate-then-reload idempotency (same cert bytes); files exist w/ modes;
`LeafFor` cert `x509.Verify`s against a pool containing root; DNS SAN present; IP host → IP SAN;
host with port normalized; cache returns identical pointer on 2nd call; 100-goroutine concurrent
`LeafFor` under `-race` yields consistent verifiable certs; `RootPEM` decodes to the root cert and
contains no key; error paths: dir is a file, corrupt cert PEM, corrupt/mismatched key PEM,
unreadable dir (skip perm test on windows). `TLSConfig().GetCertificate` returns a leaf for a
ClientHello ServerName and errors on empty ServerName.

- [ ] Write failing tests → implement → `go test ./mitm/ca/ -race -cover` PASS ≥95% → `go vet` →
  `GOOS=windows go build ./mitm/ca/` → commit.

---

### Task 2: `checksvc` — verdict-only HTTP service

**Files:** Create `interception/checksvc/checksvc.go`, `interception/checksvc/checksvc_test.go`.

**Interfaces (Produces):**
```go
type Options struct { MaxBodyBytes int64; Logger *logger.Logger }
func New(v transport.Client, opts Options) http.Handler
```

**Behavior:** Route `POST /v1/promptfence/check` only (else 404/405). Read body bounded by
MaxBodyBytes (default 8<<20) via `http.MaxBytesReader` (over-limit → 413, fail-closed block body).
Target from header `X-PromptFence-Target` (`openai`/`anthropic`) else `model.TargetUnknown`
(Normalize auto-detects from a `Host`-style value if provided via `X-PromptFence-Host`, else
unknown). `normalize.Normalize(id, model.SourceIDE, target, host, "/v1/promptfence/check", body)` —
on error 400 fail-closed block JSON. `v.Evaluate` — on error 502 fail-closed block JSON. Map verdict
to JSON `{action,reason,notice,redactions:[{offset,len}]}`; status 200 for allow/warn/redact, 403
for block. **Never** include prompt text; `redactions` carries spans + (marker only, not
replacement content). `reason`/`notice` come from `enforce.Notice` and `verdict.Reason` (engine
text, no user content). Structured logs: id, target, action, size, duration — never body.

**Tests (≥95%):** each action (drive with a fake `transport.Client` returning canned verdicts) →
right status + JSON; malformed JSON → block; over-limit → 413 block; GET/PUT → 405; wrong path →
404; missing target → unknown path OK; evaluate error → 502 block; ensure response body never
contains a sentinel prompt string; concurrent requests race-clean.

- [ ] Write failing tests → implement → `go test ./checksvc/ -race -cover` PASS ≥95% → vet →
  windows build → commit.

---

### Task 3: `cmd/pfshim` — CLI environment injector

**Files:** Create `interception/cmd/pfshim/main.go`, `interception/cmd/pfshim/env.go`,
`interception/cmd/pfshim/exec_unix.go` (`//go:build !windows`),
`interception/cmd/pfshim/exec_windows.go` (`//go:build windows`),
`interception/cmd/pfshim/env_test.go`, `interception/cmd/pfshim/main_test.go`.

**Interfaces (internal):**
```go
// env.go
func buildEnv(base []string, proxyURL, caCert, noProxy string) []string // returns child env with vars set/overridden
func defaultCADir() string        // OS-appropriate: $XDG_CONFIG_HOME/promptfence/ca or ~/.promptfence/ca; %AppData% on windows
// exec_*.go
func execChild(argv []string, env []string) error  // unix: syscall.Exec; windows: run + propagate exit code
```

**main flags:** `-proxy` (default `127.0.0.1:8080`), `-ca-cert` (default `ca.CertPath(defaultCADir())`),
`-no-proxy`, then `--` and the child argv (error if empty). Build env, exec. On unix `syscall.Exec`
replaces the process. On windows run child inheriting stdio, relay Ctrl-C, exit with child code.

**buildEnv sets:** `HTTP_PROXY`,`HTTPS_PROXY`,`http_proxy`,`https_proxy`=`http://<proxy>`;
`NO_PROXY`,`no_proxy`=merged; `NODE_EXTRA_CA_CERTS`,`REQUESTS_CA_BUNDLE`,`SSL_CERT_FILE`,
`CURL_CA_BUNDLE`,`GIT_SSL_CAINFO`=`<caCert>`. Overrides any pre-existing same-key entries exactly once.

**Tests (≥90%):** `buildEnv` — all keys present with expected values; pre-existing keys overridden
not duplicated; empty caCert omits CA vars; NO_PROXY merge; proxy already has scheme handled.
`execChild` (windows-buildable, unix-tested): run a tiny child (`os.Args[0]` re-exec trick or
`go run`? — use the test binary re-exec pattern: a `TestHelperProcess` invoked with env asserting a
var, verifying propagation) — success exit 0, non-zero code propagated, missing binary → error.
`defaultCADir` non-empty and stable. main: no `--`/empty argv → error.

- [ ] Write failing tests → implement → `go test ./cmd/pfshim/ -race -cover` PASS ≥90% → vet →
  windows+darwin build → commit.

---

### Task 4: `mitm/proxy` — goproxy MITM verdict handler  (depends on Task 1)

**Files:** Create `interception/mitm/proxy/proxy.go`, `interception/mitm/proxy/proxy_test.go`.
Modify `interception/go.mod`,`go.sum` (add `github.com/elazarl/goproxy v1.9.1`; `go mod tidy`).

**Interfaces (Produces):**
```go
type Options struct {
    MaxBodyBytes int64
    Logger       *logger.Logger
    UpstreamDialTimeout, UpstreamResponseHeaderTimeout, UpstreamTLSHandshakeTimeout time.Duration
}
func New(c *ca.CA, v transport.Client, opts Options) (*goproxy.ProxyHttpServer, error)
```

**Behavior:** `goproxy.NewProxyHttpServer()`; set a `Tr` (`http.Transport`) with the timeout knobs
(no overall timeout — SSE); `OnRequest().HandleConnect` → MITM action whose `TLSConfig` returns a
`*tls.Config` built from `c` (per-host via `c.TLSConfig()` / a `TLSConfig` func calling
`c.LeafFor(host)`); `OnRequest().DoFunc`:
- `target := normalize.DetectTarget(req.URL.Hostname())`; if method has no body / body nil / target
  Unknown-and-unparseable → return `(req,nil)` passthrough (read nothing).
- read bounded body (LimitReader+1 to detect overflow; over-limit → `refuse(413)` response, no
  forward); **restore** `req.Body` to a reader over the read bytes for the forward path.
- `Normalize(id, model.SourceProxy, target, req.Host, req.URL.Path, body)`; err → refuse(400).
- `v.Evaluate(req.Context(), ir)`; err → refuse(502).
- switch action: BLOCK → `enforce.BlockResponse` → 403 response w/ `X-PromptFence-Blocked:1`, no
  forward; REDACT → empty redactions refuse(502) else `enforce.RewriteBody` into buffer, set
  `req.Body`/`ContentLength`/`Content-Length`, stash notice in `ctx.UserData`, return `(req,nil)`;
  WARN → stash notice, `(req,nil)`; ALLOW → `(req,nil)`; default → refuse(502).
- `OnResponse` DoFunc: if `ctx.UserData` is a non-empty notice string, set sanitized
  `X-PromptFence-Notice` (≤256, strip control chars) on the response.
- `refuse(status)` builds a content-free JSON `*http.Response` with `X-PromptFence-Blocked:1`.
- Logging: id/target/action/host/size/duration only.

**Tests (≥90%):** stand up `proxy.New` on `httptest` (or `net/http/httptest.NewServer` wrapping the
goproxy handler); a fake TLS upstream (`httptest.NewTLSServer`) echoing the body; a client whose
`http.Transport` has `Proxy` set to the proxy and `RootCAs` trusting the test CA **and** the
upstream's cert (register upstream cert into the client pool; the MITM re-encrypts with the CA leaf
so client trusts CA, proxy→upstream trusts upstream cert via `Tr.TLSClientConfig`). Use a fake
`transport.Client` returning canned verdicts. Assert: ALLOW → upstream sees verbatim body, 200;
WARN → forwarded + `X-PromptFence-Notice` present; REDACT → upstream sees `[REDACTED]` not the
secret + notice; BLOCK → 403 + `X-PromptFence-Blocked`, upstream **never** hit (count requests);
over-limit → 413 no forward; normalize error (malformed JSON to a known target) → 400; evaluate
error (failing fake) → 502; non-target host → passthrough uninspected; concurrent mixed requests
race-clean; captured logger never contains the secret/body.

- [ ] Add dep, write failing tests → implement → `go test ./mitm/proxy/ -race -cover` PASS ≥90% →
  `go test ./... -race` (whole module still green) → vet → linux/darwin/windows build → commit.

---

### Task 5: `cmd/pfproxy` — proxy + check host  (depends on Tasks 1,2,4)

**Files:** Create `interception/cmd/pfproxy/main.go`, `interception/cmd/pfproxy/main_test.go`.

**Behavior:** Mirror `cmd/gateway/main.go`. Flags: `-config` (reuse `config.Load`), `-listen`
(default `127.0.0.1:8080`, loopback-enforced), `-ca-dir` (default `defaultCADir()` — replicate the
shim's logic or expose it; simplest: a local `defaultCADir()` here too, small), `-check-listen`
(default `127.0.0.1:8788`; empty disables), `-print-ca` (print `ca.CertPath(dir)` and exit 0), and
the same `-log-*` flags as cmd/gateway. `run()`: load config, init logger, validate `-listen`/
`-check-listen` are loopback (reuse a tiny local check — do not modify config), `ca.Load(caDir)`,
`dialS1(cfg.Transport, log, stop)` (copy the bounded-retry helper + `s1ConnectBudget` var pattern
from cmd/gateway — it is not exported; duplicating ~20 lines is acceptable and keeps cmd/gateway
untouched), build `proxy.New(ca, client, opts{MaxBodyBytes: cfg.Gateway.MaxBodyBytes, Logger: log,
...timeouts from cfg.Gateway})`, optional `checksvc.New(client, ...)`; serve proxy on `-listen` and
checksvc on `-check-listen` (two `http.Server`s), graceful shutdown on SIGINT/SIGTERM.

**Tests (≥90%, mirror cmd/gateway/main_test.go):** `run` with a real S1 (`transport.Serve(...,
engine.NewStub())`) + proxy: a client through the proxy sends a CONFIDENTIAL body to a fake TLS
upstream → 403 + `X-PromptFence-Blocked`, then SIGTERM → clean nil; checksvc endpoint returns a
verdict; `-print-ca` prints path; bad config → error; dial timeout (shrink budget) → error; non-
loopback `-listen` → error; SIGTERM during dial → clean nil. Helpers: freeAddr/writeConfig/
waitForHTTP (same style as cmd/gateway).

- [ ] Write failing tests → implement → `go test ./cmd/pfproxy/ -race -cover` PASS ≥90% → whole
  module `go test ./... -race` → vet → 3-OS build → commit.

---

### Task 6: `clients/vscode-ext` — VS Code/Cursor extension (depends on Task 2 contract)

**Files:** Create under `clients/vscode-ext/`: `package.json`, `tsconfig.json`, `.vscodeignore`,
`.eslintrc.json` (optional), `src/extension.ts`, `src/client.ts`, `src/verdict.ts` (types +
verdict→UX mapping + redaction-span application), `test/client.test.ts`, `test/verdict.test.ts`,
`README.md`. Use `vitest` for pure-logic unit tests (no Electron needed) + a mocked `vscode` module.

**Behavior:** Settings `promptfence.endpoint` (default `http://127.0.0.1:8788`),
`promptfence.target` (auto/openai/anthropic), `promptfence.timeoutMs` (default 3000). Commands
`promptfence.checkSelection`, `promptfence.checkClipboard`. `client.ts`: `check(endpoint, target,
text, timeoutMs)` → POSTs a provider-shaped body (`{model:"",messages:[{role:"user",
content:text}]}` for openai/auto; anthropic shape for anthropic) with `X-PromptFence-Target`,
parses the verdict JSON; **fail-closed**: network error/timeout/non-JSON → `{action:"block",
reason:"PromptFence unreachable (fail-closed)"}`. `verdict.ts`: `renderVerdict(v)` → the UX action
(pure: returns a descriptor `{severity, message, redactedText?}`), `applyRedactions(text, spans)` →
local redaction using returned offset/len (byte→string handled by encoding the same UTF-8 the
server saw; document the assumption). `extension.ts`: wires commands → client → vscode UI (status
bar / notifications / modal for block), logs action+reason only to an output channel.

**Tests (≥90% of `src/client.ts`+`src/verdict.ts`):** client success per action (mock fetch),
timeout → block, network error → block, malformed JSON → block; verdict→UX mapping table;
`applyRedactions` correct for multiple/adjacent/empty spans; target→body shape. `extension.ts` UI
wiring covered by a thin activation test with a mocked `vscode` (best-effort; the pure modules carry
the coverage).

- [ ] Set up package → write failing tests → implement → `npm ci && npm test` PASS ≥90% on pure
  modules → `npm run compile` (tsc) clean → `npm run lint` → commit.

---

### Task 7: Docs + example config

**Files:** Modify `interception/README.md` (package map + capture-paths section), `promptfence.example.yaml`
(note proxy/shim usage — no schema change), `docs/architecture.md` (capture-paths status:
proxy/shim/IDE implemented). Create `docs/mitm.md` (CA trust model, proxy/shim/IDE usage, security
warnings, cross-platform notes). No code.

- [ ] Update docs; verify links/keys against code; `go build ./...` still green (docs-only) → commit.

---

## Self-Review Notes
- Type consistency: `proxy.Options`/`checksvc.Options` both carry `MaxBodyBytes int64` + `*logger.Logger`.
- No placeholders: each task lists exact files, signatures, behavior, and test cases.
- Spec coverage: Tasks 1–7 cover CA, proxy, shim, IDE, host wiring, and docs from the spec.
- Reuse verified: every existing symbol used appears in the reuse map with its real signature.
