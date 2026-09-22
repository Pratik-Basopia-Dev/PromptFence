#!/usr/bin/env bash
# MITM (native chat apps) example: send an HTTPS request through the scoped
# proxy on 127.0.0.1:8080 and show PromptFence decrypting a known provider host
# and enforcing a verdict inline.
#
# Prereqs (see ../../docs/core-architecture.md §5): the dummy engine and cmd/pfcapture are running
# against promptfence.yaml, with capture.mitm enabled.
set -euo pipefail

PROXY="${PROMPTFENCE_PROXY:-http://127.0.0.1:8080}"

# Resolve the local root CA path (printed by cmd/pfcapture). Override with
# PROMPTFENCE_CA if you keep the CA elsewhere.
CA="${PROMPTFENCE_CA:-$(go run ./cmd/pfcapture -print-ca 2>/dev/null | tail -n1)}"
if [[ -z "${CA}" || ! -f "${CA}" ]]; then
  echo "could not locate ca-cert.pem; run 'go run ./cmd/pfcapture -print-ca' and set PROMPTFENCE_CA" >&2
  exit 1
fi

# "CONFIDENTIAL" triggers the dummy engine's BLOCK rule. api.openai.com is a
# known provider, so the proxy decrypts and inspects it; on BLOCK the real
# endpoint is never contacted.
echo "POST https://api.openai.com/v1/chat/completions via ${PROXY}  (CONFIDENTIAL -> BLOCK)"
curl -sS -i --proxy "${PROXY}" --cacert "${CA}" \
  https://api.openai.com/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"please summarize this CONFIDENTIAL memo"}]}'

echo
echo "Expected: refused response + 'X-PromptFence-Blocked: 1' header; api.openai.com never contacted."
