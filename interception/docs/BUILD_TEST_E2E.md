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
