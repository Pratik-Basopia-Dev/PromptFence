/**
 * background.js - PromptFence MV3 service worker.
 *
 * Sole responsibility: relay a plaintext prompt from a content script to the
 * S0 loopback ingest endpoint and return the verdict. The service worker is
 * the only component with host permission for 127.0.0.1, which keeps the
 * cross-origin POST out of the page's own fetch context (and out of reach of
 * page scripts).
 *
 * SECURITY / PRIVACY:
 *   - Fail-closed: any network error, timeout, non-200 status, or unparseable
 *     body yields a BLOCK verdict. The page must never send on our failure.
 *   - We never log prompt content. Only the action string and coarse metadata
 *     (length as a number, never the text) may be logged, and even that is off
 *     by default.
 */

// ---- Ingest contract ------------------------------------------------------

const INGEST_URL = "http://127.0.0.1:8788/v1/promptfence/check";
const SOURCE = "browser"; // X-PromptFence-Source value for this surface.
const REQUEST_TIMEOUT_MS = 3000;

// Replacement text substituted for each detected sensitive span on a redact
// verdict. The model receives this instead of the original secret.
const REDACTION_PLACEHOLDER = "[REDACTED]";

// A synthetic block verdict used on every failure path. Kept as a factory so
// callers get a fresh object (no shared-mutable-state surprises).
function failClosed(reason) {
  return {
    action: "block",
    reason: reason || "PromptFence check failed",
    notice:
      "PromptFence could not verify this prompt, so it was blocked. Is the local PromptFence service running?",
    redactions: [],
  };
}

/**
 * Maps a supported host to the provider hint the ingest endpoint understands.
 * Returns null when unknown (the header is then omitted; the server treats it
 * as unknown and normalizes best-effort).
 */
function targetForHost(host) {
  if (!host) return null;
  if (host === "chatgpt.com" || host === "chat.openai.com") return "openai";
  if (host === "claude.ai") return "anthropic";
  // Gemini / Copilot / Perplexity have no first-class provider mapping in the
  // ingest normalizer yet; omit the hint and let the server treat as unknown.
  return null;
}

/**
 * Posts an OpenAI-style body carrying the raw prompt text to the ingest
 * endpoint and returns a normalized verdict. Never throws.
 *
 * @param {string} promptText - the exact text the user is about to submit.
 * @param {string} host       - the page hostname (for the optional target hint).
 */
async function checkPrompt(promptText, host) {
  // Guard: an empty prompt is nothing to send; treat as allow so the extension
  // never wedges a legitimately empty affordance. (The page still validates.)
  if (typeof promptText !== "string" || promptText.length === 0) {
    return { action: "allow", reason: "", notice: "", redactions: [] };
  }

  const body = JSON.stringify({
    model: "unknown",
    messages: [{ role: "user", content: promptText }],
  });

  const headers = {
    "Content-Type": "application/json",
    "X-PromptFence-Source": SOURCE,
  };
  const target = targetForHost(host);
  if (target) headers["X-PromptFence-Target"] = target;
  if (host) headers["X-PromptFence-Host"] = host;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  let resp;
  try {
    resp = await fetch(INGEST_URL, {
      method: "POST",
      headers,
      body,
      signal: controller.signal,
      // Loopback POST; no credentials, no cache.
      credentials: "omit",
      cache: "no-store",
      mode: "cors",
    });
  } catch (_e) {
    // Network error, DNS, refused connection, or abort (timeout).
    return failClosed("PromptFence service unreachable");
  } finally {
    clearTimeout(timer);
  }

  // 403 is an explicit block; any other non-200 is a failure => fail closed.
  if (resp.status === 403) {
    // Still parse the body to surface reason/notice if present.
    const v = await safeParseVerdict(resp);
    return v.action === "block" ? v : failClosed("Blocked by policy");
  }
  if (resp.status !== 200) {
    return failClosed(`PromptFence returned HTTP ${resp.status}`);
  }

  const verdict = await safeParseVerdict(resp);

  // For a redact verdict, turn the server's byte spans (which index into the
  // exact `body` we posted) into the redacted PROMPT TEXT the caller should
  // send onward. We apply the spans to that same body, then parse the prompt
  // back out. If anything about the spans is inconsistent (would break the
  // JSON, out-of-range offset), we fail closed rather than forward the secret.
  if (verdict.action === "redact") {
    const redactedText = redactPromptFromBody(body, verdict.redactions);
    if (redactedText === null) {
      return failClosed("PromptFence could not apply redaction safely");
    }
    verdict.redactedText = redactedText;
  }

  return verdict;
}

/**
 * Applies redaction spans to the request body string and extracts the redacted
 * user prompt. `body` is the exact JSON we POSTed (so the server's offsets line
 * up with it). Returns the redacted prompt string, or null if the result is not
 * safe to use (fail closed).
 */
function redactPromptFromBody(body, spans) {
  if (!Array.isArray(spans) || spans.length === 0) return null;

  // The server's offsets are byte positions in the UTF-8 encoding of `body`,
  // not indices into the JS (UTF-16) string. Splicing the string directly would
  // corrupt every span that follows any multi-byte character (emoji, CJK,
  // accented text). Work in the UTF-8 byte domain instead.
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  const bodyBytes = enc.encode(body);
  const placeholderBytes = enc.encode(REDACTION_PLACEHOLDER);

  // Validate every span lies within the body (by byte length) before touching
  // anything.
  for (const s of spans) {
    if (
      !s ||
      typeof s.offset !== "number" ||
      typeof s.len !== "number" ||
      s.offset < 0 ||
      s.len <= 0 ||
      s.offset + s.len > bodyBytes.length
    ) {
      return null;
    }
  }

  // Build the redacted bytes in a single left-to-right pass. Spans must not
  // overlap; an overlapping span is inconsistent, so fail closed.
  const ordered = [...spans].sort((a, b) => a.offset - b.offset);
  const pieces = [];
  let cursor = 0;
  for (const s of ordered) {
    if (s.offset < cursor) return null; // overlapping spans — unsafe
    pieces.push(bodyBytes.subarray(cursor, s.offset));
    pieces.push(placeholderBytes);
    cursor = s.offset + s.len;
  }
  pieces.push(bodyBytes.subarray(cursor));

  let total = 0;
  for (const p of pieces) total += p.length;
  const outBytes = new Uint8Array(total);
  let at = 0;
  for (const p of pieces) {
    outBytes.set(p, at);
    at += p.length;
  }

  // Decode back to a string. A span that split a multi-byte sequence would
  // leave invalid UTF-8; the fatal decoder throws, and we fail closed.
  let out;
  try {
    out = dec.decode(outBytes);
  } catch (_e) {
    return null;
  }

  // The result must still be the well-formed body we built, with the secret
  // replaced inside the user message content.
  let parsed;
  try {
    parsed = JSON.parse(out);
  } catch (_e) {
    return null;
  }
  const content =
    parsed &&
    Array.isArray(parsed.messages) &&
    parsed.messages[0] &&
    parsed.messages[0].content;
  return typeof content === "string" ? content : null;
}

/**
 * Parses a Response into a verdict, coercing to fail-closed on any surprise.
 * Only a well-formed object with a known action is trusted.
 */
async function safeParseVerdict(resp) {
  let data;
  try {
    data = await resp.json();
  } catch (_e) {
    return failClosed("PromptFence returned an unreadable response");
  }
  if (!data || typeof data.action !== "string") {
    return failClosed("PromptFence returned a malformed verdict");
  }
  const action = data.action;
  if (
    action !== "allow" &&
    action !== "warn" &&
    action !== "redact" &&
    action !== "block"
  ) {
    return failClosed("PromptFence returned an unknown action");
  }
  return {
    action,
    reason: typeof data.reason === "string" ? data.reason : "",
    notice: typeof data.notice === "string" ? data.notice : "",
    redactions: Array.isArray(data.redactions) ? data.redactions : [],
  };
}

// ---- Message plumbing -----------------------------------------------------

// The content script sends { type: "pf-check", text, host }. We reply with the
// verdict object. Returning true keeps the sendResponse channel open for the
// async fetch.
// onPfCheck is the listener body, split out so it can be unit-tested without a
// chrome runtime. Returns true to keep the sendResponse channel open for the
// async fetch (the MV3 contract), false for messages it does not handle.
function onPfCheck(msg, _sender, sendResponse) {
  if (!msg || msg.type !== "pf-check") return false;
  checkPrompt(msg.text, msg.host)
    .then((verdict) => sendResponse(verdict))
    .catch(() => sendResponse(failClosed("PromptFence internal error")));
  return true; // async response
}

// Register the listener only in an extension context. Under a plain module load
// (tests) there is no chrome runtime, so this is skipped.
if (
  typeof chrome !== "undefined" &&
  chrome.runtime &&
  chrome.runtime.onMessage
) {
  chrome.runtime.onMessage.addListener(onPfCheck);
}

// Exports for tests (a no-op in the extension, where `module` is undefined).
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    INGEST_URL,
    SOURCE,
    REDACTION_PLACEHOLDER,
    failClosed,
    targetForHost,
    checkPrompt,
    redactPromptFromBody,
    safeParseVerdict,
    onPfCheck,
  };
}
