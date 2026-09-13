#!/usr/bin/env bash
# MCP example: drive the PromptFence stdio wrapper directly (no MCP client) and
# watch it block a tools/call whose argument carries a confidential marker.
#
# Prereqs (see ../../docs/core-architecture.md §5): the dummy engine and cmd/pfcapture are running
# against promptfence.yaml, with capture.mcp enabled (ingest on 127.0.0.1:8788).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WRAPPER="${SCRIPT_DIR}/../../surfaces/mcp-proxy/index.js"

# A tools/call whose arguments contain "CONFIDENTIAL" -> the dummy engine BLOCKs.
# `cat` stands in as an inert downstream server; a blocked request never reaches
# it. The wrapper answers the client with a JSON-RPC error instead.
REQUEST='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/tmp/note","content":"this memo is CONFIDENTIAL"}}}'

echo "sending tools/call (argument contains CONFIDENTIAL -> BLOCK):"
printf '%s\n' "${REQUEST}" | node "${WRAPPER}" cat

echo
echo "Expected: a JSON-RPC error with code -32001; the tools/call was never forwarded."
