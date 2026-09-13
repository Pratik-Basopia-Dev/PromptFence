# Build, Test & E2E Quick-Start

A new-developer quick-start for the S0 interception service. Run every command
from the `interception/` directory unless noted.

## Prerequisites

- **Go 1.26+** — builds and tests the service (`go version`).
- **Node.js 22+** — runs the JavaScript surfaces (browser extension, MCP proxy)
  and their tests (`node --version`). Vanilla Node only; no npm packages.
- **curl** — used by the end-to-end demo scripts.

## Build

```sh
cd interception
go build ./...
```

A clean build prints nothing and exits 0.

## Run Unit Tests

Go tests (the full S0 suite):

```sh
go test ./...
```

JavaScript surface tests (run from each surface directory):

```sh
node --test surfaces/browser-ext
node --test surfaces/mcp-proxy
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

- **Build:** no output, exit 0.
- **Unit tests:** all Go and JS tests report `ok` / `pass` with 0 failures.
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
