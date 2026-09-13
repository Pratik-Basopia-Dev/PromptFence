# Native Chat Apps Interception (MITM surface)

**Surface:** Native chat apps · **Config key:** `capture.mitm` · **Source tag:** `proxy`
· **CA:** **required** (the only surface that terminates TLS)
**Parent:** [core-architecture.md](core-architecture.md)

The MITM surface is the **scoped last resort** for native apps that cannot be
captured any other way — no browser extension, not MCP, and no configurable base
URL (standalone ChatGPT / Claude desktop and similar). To read their HTTPS request
bodies S0 must terminate TLS, which means presenting a certificate the client
trusts, minted by a **local root CA**. It decrypts **only known providers** and
tunnels every other TLS connection opaquely, then enforces the verdict inline and
forwards upstream itself (server-side enforcement).

Implemented in [`surfaces/mitm/proxy/`](../surfaces/mitm/proxy/) (the goproxy handler) and
[`surfaces/mitm/ca/`](../surfaces/mitm/ca/) (the CA + leaf minting).

---

## 1. The local root CA (`surfaces/mitm/ca`)

`ca.Load(dir)` reloads an existing CA or generates one on first run:

- **Root:** ECDSA P-256, CN `PromptFence Local Root CA`, `IsCA`, ~10-year validity.
- **Storage:** `<dir>/ca-cert.pem` (mode `0644`) and `ca-key.pem` (mode `0600`)
  under a `0700` directory. Default `<dir>` is
  `os.UserConfigDir()/promptfence/ca`. `Load` is idempotent, so trust installed
  once stays valid across restarts.
- **Leaves:** `CA.LeafFor(host)` mints an ECDSA P-256 per-host leaf (CN = host,
  ≤397-day validity, `ExtKeyUsageServerAuth`, one SAN — DNS name, or IP for a
  literal address), signed by the root and **cached** in memory behind a
  double-checked lock keyed by the normalized host.

Print the cert path without starting anything:

```sh
go run ./cmd/pfcapture -print-ca
# -> /home/you/.config/promptfence/ca/ca-cert.pem
```

> **The CA private key is a machine trust anchor.** Anyone who reads `ca-key.pem`
> can impersonate any TLS site to software that trusts this CA. Keep the
> `0600`/`0700` permissions, never copy it off the machine, never commit it. To
> revoke, delete the CA directory and remove the cert from every trust store; the
> next run mints a fresh, unrelated CA.

### Trusting the CA

- **System store** — Linux: copy to `/usr/local/share/ca-certificates/` +
  `update-ca-certificates`. macOS: `security add-trusted-cert`. Windows:
  `certutil -addstore -user Root ca-cert.pem`.
- **Per-tool env** — `NODE_EXTRA_CA_CERTS` and `GIT_SSL_CAINFO` are **additive**;
  `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE` **replace** the
  child's entire trust store (safe but restrictive — that tool can then verify
  only the hosts we MITM).
- **Production** — MDM pushes the proxy setting and the CA into the system store
  together, so managed machines are covered without per-tool setup.

Trust-store injection is **per-target**: browsers read the OS store (or Firefox's
NSS store), Electron/Node tools read the OS store plus `NODE_EXTRA_CA_CERTS`, Go
tools read the OS store or `SSL_CERT_FILE`. Because selective decryption (§3)
limits MITM to a tiny fixed host set, a machine-wide proxy setting is safe.

---

## 2. Pointing a client at the proxy

Any tool honoring `HTTP(S)_PROXY` routes through the MITM surface once it trusts
the CA and points at the proxy:

```sh
export HTTPS_PROXY=http://127.0.0.1:8080
export NODE_EXTRA_CA_CERTS=~/.config/promptfence/ca/ca-cert.pem   # additive per-tool trust
curl https://api.openai.com/v1/chat/completions -d @prompt.json
```

> **A `NO_PROXY` covering a provider host disables interception for it.** If you
> set a machine-wide proxy, audit any inherited `NO_PROXY`: an entry like
> `api.openai.com` (or `*`) lets a tool bypass the proxy for exactly the hosts S0
> must inspect. MDM-managed proxy config must not list provider hosts in `NO_PROXY`.

---

## 3. Selective decryption — a deliberate privacy choice

`cmd/pfcapture` builds the proxy via `proxy.New(ca, client, opts)` on an
`elazarl/goproxy` server. On each `CONNECT`, the handler reads the host and
decides with `normalize.DetectTarget`:

- **Known provider host** (`DetectTarget != TargetUnknown`) → `ConnectMitm`:
  terminate TLS with a CA-minted leaf and inspect.
- **Anything else** (banking, email, updates, telemetry) → `OkConnect`: splice
  through as an **opaque TCP tunnel**, never decrypted, inspected, or logged.

Host matching is normalized (`hostWithoutPort` strips the port, lowercases, and
trims trailing dots) so a `api.openai.com.` variant cannot bypass the gate. Only
AI hosts pay the double-TLS crypto cost — a major footprint/latency win on low-end
devices, and the reason MITM stays viable as a scoped surface.

---

## 4. Per-request pipeline

For a decrypted (known-provider) request, `OnRequest().DoFunc` runs with a
`recover()` guard (panic → refuse 502):

1. **Scope check** — passthrough (`req, nil`) if the host is unknown, the body is
   nil, or the method carries no body (`methodHasBody` = POST/PUT/PATCH/DELETE).
2. **Read** the body via `io.LimitReader(req.Body, max_body_bytes+1)`: read error →
   refuse 502; over-limit → refuse 413; body restored to `req.Body`.
3. **Normalize** — `normalize.Normalize(id, SourceProxy, target, req.Host,
   req.URL.Path, body)`; error → refuse 400.
4. **Evaluate** — `v.Evaluate(ctx, ir)`; error → refuse 502.
5. **Enforce:**
   - **BLOCK** → `enforce.BlockResponse` → `goproxy.NewResponse(...)` with
     `X-PromptFence-Blocked: 1`; upstream never contacted.
   - **REDACT** → empty spans → refuse 502; else `enforce.RewriteBody`, set the
     rewritten `req.Body`/`ContentLength`, stash the notice in `ctx.UserData`.
   - **WARN** → stash `Notice` in `ctx.UserData`, forward.
   - **ALLOW** → forward.
   - **unknown action** → refuse 502.

`OnResponse().DoFunc` attaches a sanitized `X-PromptFence-Notice` header when
`ctx.UserData` holds a notice string. `refuse` returns a content-free JSON body
with `X-PromptFence-Blocked: 1`.

---

## 5. Sequence

```mermaid
%%{init: {'theme':'base','themeVariables':{'darkMode':true,'primaryColor':'#2d2d2d','primaryBorderColor':'#ff6b6b','primaryTextColor':'#ff6b6b','lineColor':'#ff6b6b','textColor':'#ff6b6b','actorBkg':'#2d2d2d','actorBorder':'#ff6b6b','actorTextColor':'#ff6b6b','signalColor':'#ff6b6b','signalTextColor':'#ff6b6b','labelBoxBkgColor':'#2d2d2d','labelBoxBorderColor':'#ff6b6b','labelTextColor':'#ff6b6b','loopTextColor':'#ff6b6b','noteBkgColor':'#3a2d2d','noteTextColor':'#ffd0d0','noteBorderColor':'#ff6b6b','activationBkgColor':'#3a2d2d','activationBorderColor':'#ff6b6b'}}}%%
sequenceDiagram
    participant AP as Native app (HTTPS_PROXY set)
    participant PX as surfaces/mitm/proxy :8080
    participant CA as surfaces/mitm/ca
    participant NORM as normalize
    participant S1 as S1 (via S0 transport)
    participant UP as Provider (api.openai.com …)

    AP->>PX: CONNECT host:443
    alt DetectTarget(host) == unknown
        PX-->>AP: OkConnect — opaque TCP tunnel (never decrypted)
    else known provider
        PX->>CA: LeafFor(host)
        CA-->>PX: cached ECDSA leaf signed by local root
        AP->>PX: TLS handshake (trusts root) ✓ — request decrypted here
        PX->>PX: scope check → read body (413 over-limit, 502 unreadable)
        PX->>NORM: Normalize(id, proxy, target, host, path, body)
        NORM-->>PX: InterceptRequest | error → refuse 400
        PX->>S1: Evaluate(ctx, ir)
        S1-->>PX: model.Verdict | error → refuse 502
        alt ALLOW / WARN
            PX->>UP: forward (WARN stashes notice → X-PromptFence-Notice on response)
            UP-->>AP: response streamed back untouched
        else REDACT
            PX->>PX: RewriteBody(body, spans) (empty spans → refuse 502)
            PX->>UP: forward rewritten body + notice
            UP-->>AP: response streamed back untouched
        else BLOCK
            PX-->>AP: provider-native 403 + X-PromptFence-Blocked (upstream NEVER contacted)
        end
    end
```

---

## 6. Certificate pinning — the known hard case

Some clients **pin** their upstream certificate and reject our MITM leaf — the
single biggest risk to coverage.

**What happens today (Phase 1):** there is **no pinned-host detection and no
pinned-host policy setting**. A pinned client fails the client↔proxy TLS handshake
against our leaf, so the request is never produced and nothing reaches the
provider through S0 — fail-closed by construction rather than by decision. Two
honest caveats an operator must know:

- The failure is **not surfaced**: a rejected handshake dies inside the TLS layer
  before any request exists, so `pfcapture` logs nothing and the user sees only
  their app's own network error. This is the one place S0 is effectively silent,
  and closing it (a handshake-failure counter per host) is listed under future
  work, not implemented.
- Coverage loss is silent too: an app that pins and then *retries outside* the
  proxy (or never honored the proxy setting) egresses unmonitored. S0 cannot see
  what never reaches it.

This is precisely why MITM is a scoped last resort: wherever a client can be
captured cert-free (browser extension or MCP redirect — both pre-send), that
surface is preferred and we never rely on MITM'ing a pinned client.

---

## 7. Connection reuse (latency)

MITM does two TLS handshakes per intercepted connection (client↔proxy and
proxy↔upstream). To amortize that, the upstream transport pools keep-alive
connections. What `proxy.New` actually sets on `p.Tr`:

| Setting | Value | Why |
|---|---|---|
| `MaxIdleConnsPerHost` | 10 | the working host set is tiny (§3), so a small pool covers it |
| `MaxIdleConns` | 100 | global ceiling; reaps with the timeout below |
| `IdleConnTimeout` | 90 s | releases idle sockets on a laptop that goes quiet |
| `DialContext` timeout / `KeepAlive` | `upstream_dial_timeout` / 30 s | bounded connection setup |
| `TLSHandshakeTimeout`, `ResponseHeaderTimeout` | configurable | bound the two blocking phases |
| overall request timeout | **deliberately none** | a total timeout truncates long SSE streams |
| `ForceAttemptHTTP2` | **false** | keeps request bodies simple/replayable on the rewrite path |
| `TLSClientConfig` | unset (Go defaults) | so no `ClientSessionCache`: **upstream TLS session resumption is off** |

The last two are conscious trade-offs, not oversights — they cost a handshake and
some multiplexing in exchange for a simpler rewrite path. Enabling h2 and a
session cache is future tuning work; both are benchmark-driven, not architectural.

---

## 8. Configuration & fail-closed

- Enabled by `capture.mitm` (default on); `cmd/pfcapture` calls `ca.Load` then
  `proxy.New` on `capture.mitm.listen` (default `127.0.0.1:8080`, validated as
  loopback). `capture.mitm.ca_dir` overrides the `-ca-dir` default.
- `capture.mitm` shares `gateway.max_body_bytes`, `gateway.max_conns` and
  `gateway.max_inflight` with the other HTTP surfaces; the in-flight limiter is one
  instance shared process-wide, so all three surfaces together cannot buffer more
  than `max_inflight` bodies.
- Fail-closed matrix: 413 over-limit body · 502 unreadable body · 400 unparseable
  body · 502 `Evaluate` error · 502 empty/failed REDACT · 502 unknown action · 502
  recovered panic · 503 over `max_inflight` · pinned host → client-side handshake
  failure (§6). Nothing reaches the provider on any of these.

See [core-architecture.md](core-architecture.md) §3–§6 for the shared pipeline and
fail-closed matrix.
