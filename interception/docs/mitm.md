# S0 capture paths — MITM proxy, CLI shim, IDE client

S0's gateway (`cmd/gateway`) is a **reverse proxy**: a client must be pointed at
its loopback port explicitly. The components documented here add three *capture
paths* that put S0 in front of traffic that would otherwise bypass it — without
changing the S0→S1 verdict pipeline or the ALLOW / WARN / REDACT / BLOCK
contract. All three reuse the exact same core:

```
read (bounded) → normalize.Normalize → transport.Client.Evaluate (S1) → enforce → forward
```

Every path is **fail-closed** (any error refuses the request), **loopback-only**
where it listens, and **leak-free** (logs and refusal bodies never contain
prompt, body, token, or secret content).

| Path | Component | Source tag | How it captures |
|------|-----------|------------|-----------------|
| HTTPS MITM proxy | [`mitm/proxy`](../mitm/proxy/) + [`cmd/pfproxy`](../cmd/pfproxy/) | `SourceProxy` | Standard `HTTP(S)_PROXY`; decrypts TLS for known providers |
| CLI shim | [`cmd/pfshim`](../cmd/pfshim/) | *(sets env only)* | Injects proxy + CA env vars, then `exec`s the child |
| IDE client | [`checksvc`](../checksvc/) + [`clients/vscode-ext`](../../clients/vscode-ext/) | `SourceIDE` | Explicit pre-send verdict check over HTTP |

---

## 1. The local Root CA ([`mitm/ca`](../mitm/ca/))

To read HTTPS request bodies the proxy must terminate TLS, which means presenting
a certificate the client trusts for e.g. `api.openai.com`. `mitm/ca` generates a
**local root CA** once and mints short-lived per-host leaf certificates on demand.

- **Storage:** `<ca-dir>/ca-cert.pem` (mode `0644`) and `ca-key.pem` (mode
  `0600`, private). The directory is created `0700`. Default `<ca-dir>` is
  `os.UserConfigDir()/promptfence/ca` (Windows `%AppData%`, macOS
  `~/Library/Application Support`, Linux `$XDG_CONFIG_HOME` or `~/.config`),
  falling back to `./promptfence/ca`.
- **Root:** ECDSA P-256, ~10-year validity, `CA:TRUE, pathlen:0`.
- **Leaves:** ECDSA P-256, ≤397-day validity, `ExtKeyUsageServerAuth`, one SAN
  (DNS name, or IP if the host is a literal address), cached in memory per host.
- **Idempotent:** `ca.Load(dir)` reloads an existing CA rather than regenerating,
  so the trust you install stays valid across restarts.

> **The CA private key is a trust anchor for your machine.** Anyone who reads
> `ca-key.pem` can impersonate any TLS site to software that trusts this CA.
> Keep the `0600`/`0700` permissions, do not copy the key off the machine, and
> do not commit it. To revoke, delete the CA directory and remove the cert from
> every trust store below; the next run mints a fresh, unrelated CA.

### Trusting the CA

Print the cert path without starting anything:

```sh
go run ./cmd/pfproxy -print-ca
# -> /home/you/.config/promptfence/ca/ca-cert.pem
```

Install it where your clients look for trust roots:

- **System store** — Linux: copy to `/usr/local/share/ca-certificates/` +
  `update-ca-certificates`. macOS: `security add-trusted-cert`. Windows:
  `certutil -addstore -user Root ca-cert.pem` (or the Certificates MMC).
- **Per-tool env** — the CLI shim sets these for the child process
  automatically (see §3): `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`,
  `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`.

> **Note — the replace-style CA env vars fail closed for non-provider HTTPS.**
> `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE` *replace* the
> child's entire trust store with only the PromptFence CA, so a tool relying on
> them can no longer verify any HTTPS host we do **not** MITM (its handshake
> fails closed). This is safe but restrictive: for mixed workloads, prefer
> installing the CA into the **system store** (see above) or point these vars at
> a *combined* bundle that appends the PromptFence CA to the system roots.
> `NODE_EXTRA_CA_CERTS` and `GIT_SSL_CAINFO` are additive and do not have this
> effect.

---

## 2. HTTPS MITM proxy ([`cmd/pfproxy`](../cmd/pfproxy/))

`pfproxy` runs an [`elazarl/goproxy`](https://github.com/elazarl/goproxy) forward
proxy wired to the verdict pipeline, plus the optional IDE check service (§4).

```sh
# Terminal 1 — the S1 host
go run ./cmd/s1 -config promptfence.yaml

# Terminal 2 — the proxy (starts in any order; it retries the S1 dial)
go run ./cmd/pfproxy -config promptfence.yaml

# Terminal 3 — a client, trusting the CA and pointed at the proxy
export HTTPS_PROXY=http://127.0.0.1:8080
curl https://api.openai.com/v1/chat/completions -d @prompt.json
```

**Flags:** `-config` (reuses `promptfence.yaml`, no new schema), `-listen`
(default `127.0.0.1:8080`, loopback-enforced), `-ca-dir`, `-check-listen`
(default `127.0.0.1:8788`; empty disables checksvc), `-print-ca`, and the
standard `-log-*` flags.

**Selective decryption — a deliberate privacy choice.** On `CONNECT`, the proxy
MITM-decrypts **only known provider hosts** (`normalize.DetectTarget(host) !=
Unknown`, i.e. the Anthropic/OpenAI endpoints). Every other host is passed
through as an **opaque TCP tunnel** — unrelated HTTPS (your bank, email, other
APIs) is never decrypted, inspected, or logged. This also keeps latency and
memory off the hot path for traffic S0 does not care about.

**Per-request behavior** (known providers only):

| Verdict | Proxy action |
|---------|--------------|
| ALLOW | Forward the original body unchanged |
| WARN | Forward + `X-PromptFence-Notice` header (sanitized) |
| REDACT | Rewrite the body via `enforce.RewriteBody`, reset `ContentLength` (net/http re-derives the header), forward + notice |
| BLOCK | Return `403` + `X-PromptFence-Blocked: 1`; **never contacts the upstream** |
| any error | Refuse (`400`/`413`/`502`) + `X-PromptFence-Blocked: 1`; never forwards |

Bodyless methods (GET/HEAD/…) and requests to unknown targets pass through
without a body read. Bodies are read bounded (`max_body_bytes`, default 8 MiB);
larger requests are refused `413`. Streaming (SSE) responses are not truncated —
the upstream client bounds connection *setup* only, not total duration.

---

## 3. CLI shim ([`cmd/pfshim`](../cmd/pfshim/))

`pfshim` is an environment injector for tools that honor `HTTP(S)_PROXY`
(curl, git, node, python-requests, most SDKs). It sets the proxy and CA-trust
variables, then **replaces itself** with the target command so there is no
extra process, pipe, or latency in the data path.

```sh
# Route a tool's AI traffic through a running pfproxy:
go run ./cmd/pfshim -- curl https://api.openai.com/v1/chat/completions -d @prompt.json
go run ./cmd/pfshim -proxy 127.0.0.1:8080 -ca-cert ~/.config/promptfence/ca/ca-cert.pem -- python app.py
```

**Flags** (before the `--`): `-proxy` (default `127.0.0.1:8080`), `-ca-cert`
(path to trust; when set, the CA env vars in §1 are exported), `-no-proxy`
(merged with any existing `NO_PROXY`). Everything after `--` is the child
command and its arguments, run verbatim.

> **Note — NO_PROXY cannot silently disable interception.** After merging the
> inherited `NO_PROXY` with `-no-proxy`, the shim **strips** any `*` and any
> entry that resolves to a known provider host (`normalize.DetectTarget != Unknown`)
> from the final value it hands the child, printing one line to stderr when it
> does. A pre-existing `NO_PROXY=api.openai.com` (or `*`) therefore cannot make
> the child bypass the proxy for exactly the hosts S0 must inspect.

**Cross-platform exec:** on Unix the shim uses `syscall.Exec` (the child *becomes*
the shim's PID — signals and exit codes are the child's directly). On Windows,
where `exec` semantics differ, it launches the child as a subprocess, relays
signals, and propagates the exit code. The shim never inspects or logs the
child's traffic — that is the proxy's job.

---

## 4. IDE client ([`checksvc`](../checksvc/) + [`clients/vscode-ext`](../../clients/vscode-ext/))

Editors and their AI assistants often use their own HTTP stacks that ignore
proxy env vars, so instead of transparent interception the IDE path is an
**explicit pre-send check**. `checksvc` exposes one loopback endpoint:

```
POST /v1/promptfence/check
  Content-Type: application/json
  X-PromptFence-Target: openai | anthropic   (optional; auto-detected otherwise)
  X-PromptFence-Host:   <origin host>         (optional)
  body: a provider-shaped JSON request

-> 200 {allow|warn|redact}  or  403 {block}   (4xx/5xx on error, still fail-closed)
   { "action", "reason", "notice", "redactions": [ { "offset", "len" } ] }
```

The response carries **only** the action, human-readable strings, and redaction
**spans** (byte offset + length) — never the prompt text back. It is verdict-only:
`checksvc` does not forward anything upstream.

The VS Code / Cursor extension ([`clients/vscode-ext`](../../clients/vscode-ext/))
adds two commands — **Check Selection** and **Check Clipboard** — that POST the
text to `checksvc` and surface the verdict (status bar for ALLOW, warning for
WARN, an info toast with *Copy Redacted* for REDACT, a modal for BLOCK). Its
client fails closed to BLOCK on any network error, timeout, or malformed
response, and it never logs prompt text — only the action and reason. Redaction
spans are applied over the **UTF-8 byte encoding** of the text (matching what
the server saw), so multibyte characters are handled correctly. Configure via
`promptfence.endpoint` (default `http://127.0.0.1:8788`), `promptfence.target`,
and `promptfence.timeoutMs`.

---

## Security summary

- **Loopback-only listeners.** Both `-listen` and `-check-listen` are rejected
  at startup unless they resolve to `127.0.0.0/8`, `::1`, or `localhost`.
- **Fail-closed everywhere.** No verdict, a malformed body, an over-limit body,
  a redact verdict with no spans, or an unknown action all refuse the request;
  nothing reaches the provider on an error.
- **Selective TLS interception.** Only known provider hosts are decrypted; all
  other TLS is tunneled opaquely.
- **Leak-free.** Logs and refusal/notice payloads carry only request id, target,
  action, host, byte size, and duration — never prompt, body, token, or secret
  content. The `X-PromptFence-Notice` header is control-character-stripped and
  length-bounded so a hostile S1 `Reason` cannot inject headers.
- **Protect the CA key.** `ca-key.pem` is `0600` under a `0700` directory; treat
  it as a machine trust anchor. Delete the CA directory and remove the cert from
  your trust stores to fully revoke.
