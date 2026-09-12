#!/usr/bin/env bash
#
# claude-code-hook.sh - PromptFence UserPromptSubmit hook for Claude Code.
#
# Claude Code invokes this script when the user submits a prompt. It receives
# the hook payload as JSON on stdin, extracts the prompt text, POSTs it to the
# PromptFence S0 ingest endpoint, and enforces the verdict:
#
#   allow  -> exit 0 (prompt proceeds unchanged)
#   warn   -> exit 0, notice printed to stdout (added to context / shown)
#   redact -> BLOCK (exit 2). A shell hook cannot safely apply the server's
#             byte-span redactions to the model's transcript, so per the ingest
#             contract we fail closed and tell the user to edit the prompt.
#   block  -> exit 2, reason/notice printed to stderr (prompt is rejected)
#
# UserPromptSubmit hook I/O contract (Claude Code):
#   - stdin: JSON, includes at least { "prompt": "<text>", ... }
#   - exit 0: allow. stdout is added to the model context.
#   - exit 2: block. stderr is shown to the user and the prompt is NOT sent.
#   - any other non-zero exit: non-blocking error (Claude Code shows stderr but
#     proceeds). We deliberately never use those codes on a security decision;
#     every failure path maps to exit 2 (fail-closed BLOCK).
#
# DEPENDENCIES: bash, curl. Optional: jq (used when present for robust JSON
#   parsing/escaping; a pure-shell fallback is used otherwise).
#
# PRIVACY: prompt content is never written to logs, stdout, or stderr except
#   as required to echo a warn/block notice from the server (which is
#   server-authored text, not the prompt).

set -u

# ---- Ingest contract -------------------------------------------------------

INGEST_URL="${PROMPTFENCE_INGEST_URL:-http://127.0.0.1:8788/v1/promptfence/check}"
SOURCE="hook"
TIMEOUT_SECS="${PROMPTFENCE_TIMEOUT_SECS:-3}"

# Fail-closed block. Prints a notice to stderr and exits 2 so Claude Code
# rejects the prompt.
block_fail_closed() {
  local msg="${1:-PromptFence could not verify this prompt, so it was blocked.}"
  echo "PromptFence: ${msg}" >&2
  echo "PromptFence: is the local PromptFence service running on ${INGEST_URL}?" >&2
  exit 2
}

command -v curl >/dev/null 2>&1 || block_fail_closed "curl not found on PATH"

HAVE_JQ=0
if command -v jq >/dev/null 2>&1; then HAVE_JQ=1; fi

# ---- Read hook payload -----------------------------------------------------

STDIN_JSON="$(cat)"
if [ -z "${STDIN_JSON}" ]; then
  # No payload => nothing to check. Fail closed rather than allow blind.
  block_fail_closed "empty hook payload"
fi

# Extract the prompt text.
if [ "${HAVE_JQ}" -eq 1 ]; then
  PROMPT="$(printf '%s' "${STDIN_JSON}" | jq -r '.prompt // empty')"
else
  # Minimal fallback extractor. Best-effort only; install jq for correctness.
  # Pulls the first "prompt":"..." string value, unescaping \" and \\.
  PROMPT="$(printf '%s' "${STDIN_JSON}" \
    | sed -n 's/.*"prompt"[[:space:]]*:[[:space:]]*"\(\([^"\\]\|\\.\)*\)".*/\1/p' \
    | sed 's/\\"/"/g; s/\\\\/\\/g')"
fi

# An empty prompt is nothing to check; allow so the hook never wedges.
if [ -z "${PROMPT}" ]; then
  exit 0
fi

# ---- Build request body ----------------------------------------------------
# OpenAI-style body carrying the raw prompt, per the ingest contract.

if [ "${HAVE_JQ}" -eq 1 ]; then
  BODY="$(jq -cn --arg p "${PROMPT}" \
    '{model:"unknown", messages:[{role:"user", content:$p}]}')"
else
  # Escape the prompt for JSON embedding (backslash, quote, control chars).
  ESCAPED="$(printf '%s' "${PROMPT}" \
    | sed 's/\\/\\\\/g; s/"/\\"/g' \
    | awk 'BEGIN{ORS=""} {gsub(/\t/,"\\t"); print} {print "\\n"} END{}' \
    | sed 's/\\n$//')"
  BODY="{\"model\":\"unknown\",\"messages\":[{\"role\":\"user\",\"content\":\"${ESCAPED}\"}]}"
fi

# ---- Call ingest endpoint --------------------------------------------------
# -s silent, -S show errors, write the HTTP status on the last line so we can
# split body from status without a temp file leaking prompt content.

RESP="$(printf '%s' "${BODY}" | curl -sS \
  --max-time "${TIMEOUT_SECS}" \
  -X POST "${INGEST_URL}" \
  -H "Content-Type: application/json" \
  -H "X-PromptFence-Source: ${SOURCE}" \
  -w $'\n%{http_code}' \
  --data-binary @- 2>/dev/null)"
CURL_RC=$?

if [ ${CURL_RC} -ne 0 ]; then
  block_fail_closed "PromptFence service unreachable (curl rc=${CURL_RC})"
fi

# Last line is the status code; everything before it is the JSON body.
HTTP_CODE="$(printf '%s' "${RESP}" | tail -n1)"
JSON_BODY="$(printf '%s' "${RESP}" | sed '$d')"

# Any status other than 200 (allow/warn/redact) or 403 (explicit block) is a
# failure => fail closed. 403 falls through to parsing so we surface the reason.
if [ "${HTTP_CODE}" != "200" ] && [ "${HTTP_CODE}" != "403" ]; then
  block_fail_closed "PromptFence returned HTTP ${HTTP_CODE}"
fi

# ---- Parse verdict ---------------------------------------------------------

if [ "${HAVE_JQ}" -eq 1 ]; then
  ACTION="$(printf '%s' "${JSON_BODY}" | jq -r '.action // empty' 2>/dev/null)"
  REASON="$(printf '%s' "${JSON_BODY}" | jq -r '.reason // empty' 2>/dev/null)"
  NOTICE="$(printf '%s' "${JSON_BODY}" | jq -r '.notice // empty' 2>/dev/null)"
else
  ACTION="$(printf '%s' "${JSON_BODY}" | sed -n 's/.*"action"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p')"
  REASON="$(printf '%s' "${JSON_BODY}" | sed -n 's/.*"reason"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  NOTICE="$(printf '%s' "${JSON_BODY}" | sed -n 's/.*"notice"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
fi

# ---- Enforce ---------------------------------------------------------------

case "${ACTION}" in
  allow)
    exit 0
    ;;
  warn)
    # stdout on exit 0 is surfaced to the user / added to context.
    [ -n "${NOTICE}" ] && echo "PromptFence warning: ${NOTICE}"
    [ -z "${NOTICE}" ] && [ -n "${REASON}" ] && echo "PromptFence warning: ${REASON}"
    exit 0
    ;;
  redact)
    # Cannot safely apply byte-span redactions here; fail closed per contract.
    block_fail_closed "${NOTICE:-sensitive content detected; edit the prompt to remove it before resubmitting}"
    ;;
  block)
    block_fail_closed "${REASON:-${NOTICE:-blocked by policy}}"
    ;;
  *)
    # Unknown / missing action => fail closed.
    block_fail_closed "malformed or unknown verdict"
    ;;
esac
