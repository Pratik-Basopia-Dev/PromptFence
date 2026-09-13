# Build, Test & E2E Quick-Start

A new-developer quick-start for the S0 interception service. Run every command
from the `interception/` directory unless noted.

## Prerequisites

- **Go 1.26+** — builds and tests the service (`go version`).
- **Node.js 22+** — runs the JavaScript surfaces (browser extension, MCP proxy)
  and their tests (`node --version`). Vanilla Node only; no npm packages.
- **curl** — used by the end-to-end demo scripts.

## Build

Build the capture-host binary. `-o pfcapture` is required to get an executable
on disk — see the note below on why:

```sh
cd interception
go build -o pfcapture ./cmd/pfcapture
```

This writes an executable named `pfcapture` (~20 MB) into the current directory.
Run `./pfcapture -h` to confirm it works. There are two `main` packages in the
repo — `./cmd/pfcapture` (the real capture host) and
`./example/dummy-content-inspection` (the stub engine used for E2E below).

To just verify the *whole* tree compiles without producing a binary:

```sh
go build ./...
```

> **Why `go build ./...` produces nothing:** when `go build` is given multiple
> packages (which `./...` expands to), it compiles them only as a check and
> discards the results — no binary is written and no output means success. Only
> `go build -o <name> <single-main-package>` writes an executable.

## Run Unit Tests

Go tests (the full S0 suite). Use `-count=1` to force a real run — without it,
Go prints `(cached)` and reuses previous results for unchanged packages:

```sh
go test -count=1 ./...
```

JavaScript surface tests. `node --test` discovers `*.test.js` in the directory
it runs from, so `cd` into each surface (the subshells below leave you back in
`interception/`):

```sh
(cd surfaces/browser-ext && node --test)
(cd surfaces/mcp-proxy && node --test)
```

## End-to-End Testing

The E2E path needs two local processes running: the stub S1 engine host and the
capture host. Both read `promptfence.yaml` (all capture surfaces are enabled by
default, bound to loopback). Start each in its own terminal from `interception/`:

```sh
# Terminal 1 — stub S1 engine host
go run ./example/dummy-content-inspection -config promptfence.yaml

# Terminal 2 — capture surfaces (checksvc ingest on 127.0.0.1:8788, gateway :8787, mitm :8080)
go run ./cmd/pfcapture -config promptfence.yaml
```

With both running, drive the MCP surface (the simplest path — cert-free, no
network) in a third terminal:

```sh
./example/mcp/run.sh
```

This sends a `tools/call` whose argument contains `CONFIDENTIAL`, which the stub
engine BLOCKs. Other demos: `./example/gateway/demo.sh` and
`./example/mitm/demo.sh` (the MITM demo also needs the local CA — see
Troubleshooting).

## Expected Result

- **Build:** an executable `pfcapture` appears in `interception/`; `go build
  ./...` prints nothing and exits 0.
- **Unit tests:** every Go package prints `ok <package> <time>` (the `proto`
  package shows `[no test files]`, which is expected); JS tests report `pass`
  with 0 failures.
- **E2E (MCP):** the wrapper answers with a JSON-RPC error (code `-32001`) and
  the blocked `tools/call` is never forwarded downstream.
- **E2E (gateway/mitm):** an HTTP error response carrying the
  `X-PromptFence-Blocked: 1` header; the upstream provider is never contacted.

## Troubleshooting

- **Connection refused on 127.0.0.1:8788 / demo hangs** — the two `go run`
  processes aren't both up yet. Start the dummy engine and `pfcapture` first and
  leave them running.
- **`address already in use`** — a previous run is still holding `:8788`,
  `:8787`, or `:8080`. Stop the old process (or disable that surface under
  `capture:` in `promptfence.yaml`).
- **MITM demo can't find the CA** — the MITM surface is the only one needing a
  certificate. Print its path and pass it in:
  `PROMPTFENCE_CA=$(go run ./cmd/pfcapture -print-ca | tail -n1) ./example/mitm/demo.sh`.
- **`node: command not found` / test flags rejected** — Node is missing or
  below v22; the `--test` runner needs Node 22+.

## Diagnosing a request

Start with the `pfcapture: effective config` line, which every run emits at
startup without any extra flag: it is the configuration actually in force,
defaults included, and it is the right thing to attach to a bug report.

For anything it does not explain, add `-log-level debug`:

```sh
go run ./cmd/pfcapture -config promptfence.yaml -log-level debug
```

That adds about three records per request — deliberately not a trace of every
stage, only the facts that locate a fault. They carry counts, sizes and durations
only, never prompt content. See §8 of [core-architecture.md](core-architecture.md)
for the full record list.

Reading a trace, in the order the questions usually get asked:

- **"My app isn't being inspected."** Look for `proxy: CONNECT tunneled
  uninspected` and check the `host` field — a host that fails `DetectTarget` is
  tunneled undecrypted by design. `proxy: known host not inspected` is the rarer
  case: a recognized host skipped because the request carried no body.
- **"It found nothing in my prompt."** `… normalized` with `prompt_spans: 0` on a
  non-empty `body_bytes` means the parser did not recognize the request shape, so
  there was nothing to inspect. Non-zero spans means S1 looked and decided.
- **"It's slow."** Three numbers, and exactly one will be large: `shm: round trip`
  `took` (S1's own service time), the same record's `pool_wait` (queuing on shm
  `slots`), and `gateway: upstream responded` `took` (the provider). If none of
  them is, look for a `… slow admission` record — it appears only when admission
  queued for more than 25 ms, which means `max_inflight` is the constraint.
- **"Everything is blocked / 502."** The `warn`/`error` line names the cause — a
  transport error, a rejected verdict ceiling, or a refused upstream dial. In gRPC
  mode `grpc: round trip failed` adds the status code, which separates "S1 is
  down" from "S1 is slow" from "bad auth token". Around an S1 restart, look for
  `shm: discarded dirty conn` followed by `shm: redialed` and `shm: arena
  re-mapped`; that sequence is a successful automatic recovery.

Add `-log-file /path/pf.log` to capture a trace to disk (Lumberjack rotates it at
100 MB, keeping 5 gzipped backups for 30 days). Without it, logs go to stderr and
nothing rotates them.

### When the Go log says nothing at all

`-log-level debug` covers the Go process only. Two surfaces run outside it and sit
*upstream* of `checksvc`, so if the request never arrives there is nothing for the
Go side to log — an empty log is itself the clue that the fault is here.

**Browser extension.** Open `chrome://extensions`, click the extension's "service
worker" link to get its console, and turn diagnostics on:

```js
chrome.storage.local.set({ pfDebug: true })
```

It takes effect immediately — no reload — because a service worker cannot be
restarted on demand, and it covers the content script too. Then reproduce, and
read the record rather than the banner: every failure reaches the page as the same
"could not verify this prompt" block, so the banner cannot tell you which one it
was. `ingest unreachable` with `timed_out: false` means nothing is listening on
:8788 (is `pfcapture` running?); with `timed_out: true` it means something is, but
did not answer within `timeout_ms`. `ingest refused this surface (403)` is not a
fault at all — it is `capture.browser` switched off in `promptfence.yaml`, which
otherwise looks exactly like "the extension blocks everything". If the console is
empty even with the flag on, the extension never hooked the page: look for
`PromptFence: network interceptor active on <host>`, which is printed
unconditionally, and if it is missing the host is not a configured surface.

**MCP stdio wrapper.** Add the flag to the server's entry in `mcp.json`:

```json
"env": { "PROMPTFENCE_DEBUG": "1" }
```

Records go to **stderr**, which the MCP client collects into its own per-server log
(the location is the client's business, not ours). They cannot go to stdout — that
is the JSON-RPC channel, and a log line there is read by the client as a malformed
message, so the symptom of getting this wrong is a server that appears to crash on
connect.

Neither surface logs prompt text at any setting: the extension logs the prompt's
length as a number, and both pass server-supplied strings through the same
sanitizer the Go side uses.
