#!/usr/bin/env bash
# Gateway (base-URL redirect) example: send a prompt through the reverse proxy
# on 127.0.0.1:8787 and show PromptFence enforcing a verdict inline.
#
# Prereqs (see ../../docs/core-architecture.md §5): the dummy engine and cmd/pfcapture are running
# against promptfence.yaml, with capture.base_url enabled.
set -euo pipefail

GATEWAY="${PROMPTFENCE_GATEWAY:-http://127.0.0.1:8787}"

# "CONFIDENTIAL" triggers the dummy engine's BLOCK rule. The gateway refuses the
# request BEFORE contacting gateway.upstream, so this works with no real model.
echo "POST ${GATEWAY}/v1/chat/completions  (prompt contains CONFIDENTIAL -> BLOCK)"
curl -sS -i "${GATEWAY}/v1/chat/completions" \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"please summarize this CONFIDENTIAL memo"}]}'

echo
echo "Expected: HTTP error + 'X-PromptFence-Blocked: 1' header; upstream never contacted."
