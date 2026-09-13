#!/usr/bin/env node
/**
 * redact.js - Pure content-extraction and redaction helpers for the PromptFence
 * MCP stdio wrapper (index.js).
 *
 * These functions are deliberately free of process/IO/state so they can be unit
 * tested in isolation. index.js wires them to the live JSON-RPC streams.
 *
 *   extractLeaves(msg)                       -> [{ value, set(newValue) }]
 *   mapBodySpansToText(text, spans)          -> [{ s, e }] | null
 *   rewriteWithRedactions(msg, leaves, text, spans) -> string | null
 *
 * The checker sees an OpenAI-shaped body whose `content` is the newline-joined
 * concatenation of the message's string leaves. It returns redaction spans as
 * byte offsets into that body. These helpers translate those byte spans back
 * onto the live message tree and rewrite the sensitive leaves in place.
 *
 * Every function fails closed: any inconsistency between what we posted and what
 * we can reconstruct returns null, and the caller then blocks rather than
 * forwarding a request it cannot safely redact.
 */

"use strict";

// Substituted for each detected sensitive span on a redact verdict; the
// downstream server receives this instead of the original secret.
const REDACTION_MARKER = "[REDACTED]";

/**
 * Collect the checkable string leaves of a gated JSON-RPC request. Each leaf is
 * { value, set(newValue) }, where set() writes the (possibly redacted) value
 * back into the live message tree in place. We gather all non-empty string
 * leaves of the params (tool arguments, prompt arguments). This is deliberately
 * broad: better to over-check than to miss an exfil channel.
 *
 * The concatenation `leaves.map(l => l.value).join("\n")` is the exact text we
 * send to the checker, so the checker's byte spans can be mapped back onto it.
 */
function extractLeaves(msg) {
  const params = msg && msg.params;
  if (!params) return [];
  const leaves = [];
  collectLeaves(params.arguments, leaves, 0, null, null);
  // prompts/get and some tools nest content differently; sweep the whole
  // params object as a fallback but skip obviously non-content keys.
  if (leaves.length === 0) collectLeaves(params, leaves, 0, null, null);
  return leaves;
}

function collectLeaves(node, out, depth, parent, key) {
  if (depth > 8 || node == null) return; // bound recursion
  if (typeof node === "string") {
    // Only capture leaves we can also write back to (parent + key). A bare
    // top-level string param has no container and cannot be redacted in place.
    if (node.length > 0 && parent != null) {
      out.push({
        value: node,
        set(nv) {
          parent[key] = nv;
        },
      });
    }
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      collectLeaves(node[i], out, depth + 1, node, i);
    }
    return;
  }
  if (typeof node === "object") {
    for (const k of Object.keys(node)) {
      // Skip pure identifiers/metadata that are never user content.
      if (k === "name" || k === "uri" || k === "mimeType") continue;
      collectLeaves(node[k], out, depth + 1, node, k);
    }
  }
}

/**
 * Translate the checker's redaction spans — byte offsets into the OpenAI-shaped
 * body we POSTed — into spans over `text` (the joined leaf string), expressed as
 * JS code-unit offsets. Returns an array of { s, e } or null if anything is
 * inconsistent (in which case the caller fails closed and blocks).
 *
 * The posted body is exactly:
 *   {"model":"unknown","messages":[{"role":"user","content":"<escaped text>"}]}
 * so a span lands inside the escaped `content` region. We rebuild the escaped
 * form character-by-character to map each body byte back to the text code unit
 * it came from, and cross-check that our reconstruction matches what
 * JSON.stringify actually produced (guards escaping/ordering/astral surprises).
 */
function mapBodySpansToText(text, spans) {
  const PREFIX = '{"model":"unknown","messages":[{"role":"user","content":"';
  const SUFFIX = '"}]}';
  const esc = JSON.stringify(text).slice(1, -1);
  const body = JSON.stringify({
    model: "unknown",
    messages: [{ role: "user", content: text }],
  });
  // Shape check without concatenating another full copy of the escaped text:
  // startsWith(esc, PREFIX.length) compares in place.
  if (
    body.length !== PREFIX.length + esc.length + SUFFIX.length ||
    !body.startsWith(PREFIX) ||
    !body.startsWith(esc, PREFIX.length) ||
    !body.endsWith(SUFFIX)
  ) {
    return null; // unexpected body shape
  }

  const prefixBytes = Buffer.byteLength(PREFIX, "utf8");
  const escBytes = Buffer.byteLength(esc, "utf8");

  // byteToUnit[b] = code-unit index in `text` of the char occupying esc byte b.
  // isBoundary[b] = 1 when esc byte b is the first byte of a char's escape (or
  // the trailing sentinel). A span endpoint that is not a boundary landed in the
  // middle of a multi-byte char or escape sequence and must be rejected.
  //
  // Typed arrays, not `new Array(n)`: these are indexed by BYTE of the escaped
  // text, so a large prompt allocates one entry per byte. Boxed arrays cost ~8
  // bytes per slot (~16 bytes/byte across the two), which turned a few-MB prompt
  // into a tens-of-MB spike on a low-memory laptop. Uint32Array + Uint8Array
  // cost exactly 5 bytes/byte and are pre-zeroed (no fill pass).
  const byteToUnit = new Uint32Array(escBytes + 1);
  const isBoundary = new Uint8Array(escBytes + 1);
  let bi = 0;
  let unit = 0;
  let escCursor = 0; // how much of `esc` the rebuild has matched so far
  for (const cp of text) {
    // JSON escaping of exactly this code point, matching JSON.stringify(text).
    const e = JSON.stringify(cp).slice(1, -1);
    // Compare against `esc` in place rather than accumulating a `rebuilt` string:
    // the concatenation was a second full copy of the escaped prompt.
    if (!esc.startsWith(e, escCursor)) return null;
    escCursor += e.length;
    const nb = Buffer.byteLength(e, "utf8");
    if (bi + nb > escBytes) return null;
    isBoundary[bi] = 1; // start of this char's escape
    for (let b = 0; b < nb; b++) byteToUnit[bi++] = unit;
    unit += cp.length; // 1 (BMP) or 2 (astral) code units
  }
  byteToUnit[bi] = unit; // sentinel == text.length
  isBoundary[bi] = 1; // end-of-content is a valid boundary
  if (escCursor !== esc.length || bi !== escBytes || unit !== text.length) {
    return null;
  }

  const out = [];
  for (const s of spans) {
    if (!s || typeof s.offset !== "number" || typeof s.len !== "number") {
      return null;
    }
    if (s.len < 0) return null; // negative length is malformed → fail closed
    if (s.len === 0) continue; // empty span: nothing to redact
    const escStart = s.offset - prefixBytes;
    const escEnd = s.offset + s.len - prefixBytes;
    // A span that reaches into the JSON envelope (not the content) is malformed.
    if (escStart < 0 || escEnd > escBytes || escEnd < escStart) return null;
    // A span must fall on char boundaries in the escaped form; an endpoint
    // landing mid-escape or mid-multibyte-char would otherwise silently snap
    // to the enclosing char's start and redact the wrong range. Fail closed.
    if (!isBoundary[escStart] || !isBoundary[escEnd]) return null;
    out.push({ s: byteToUnit[escStart], e: byteToUnit[escEnd] });
  }
  return out;
}

/**
 * Apply the checker's redactions to the live message and return the rewritten
 * JSON-RPC line, or null if the redaction cannot be applied safely (fail
 * closed). Each detected span is replaced with REDACTION_MARKER inside the leaf
 * it falls in; a span straddling two leaves yields a marker in each (the secret
 * is removed from both). Mutates `msg` in place only on the success path — the
 * caller discards `msg` when this returns null.
 */
function rewriteWithRedactions(msg, leaves, text, spans) {
  if (!Array.isArray(spans) || spans.length === 0) return null;
  const textSpans = mapBodySpansToText(text, spans);
  if (!textSpans || textSpans.length === 0) return null;

  // Sort spans by start once so each leaf can scan only the spans that can
  // possibly reach it. The previous full scan per leaf was O(leaves x spans):
  // a message with many leaves and many detections walked the whole span list
  // for every leaf, which is the shape that turns a large prompt into seconds
  // of CPU on an endpoint.
  textSpans.sort((x, y) => x.s - y.s);
  let first = 0; // spans before this end at or before the current leaf's start

  let cursor = 0;
  for (const leaf of leaves) {
    const ls = cursor;
    const le = cursor + leaf.value.length;
    // `ls` only ever increases, so a span already behind it stays behind it.
    while (first < textSpans.length && textSpans[first].e <= ls) first++;
    // Intra-leaf ranges (leaf-relative) for every span overlapping this leaf.
    const ranges = [];
    for (let i = first; i < textSpans.length; i++) {
      const sp = textSpans[i];
      if (sp.s >= le) break; // sorted by start: nothing further can overlap
      const a = Math.max(sp.s, ls);
      const b = Math.min(sp.e, le);
      if (b > a) ranges.push([a - ls, b - ls]);
    }
    if (ranges.length > 0) {
      // Right-to-left so earlier offsets stay valid as we splice.
      ranges.sort((x, y) => y[0] - x[0]);
      let v = leaf.value;
      for (const [a, b] of ranges) {
        v = v.slice(0, a) + REDACTION_MARKER + v.slice(b);
      }
      leaf.set(v);
    }
    cursor = le + 1; // +1 for the "\n" that join() inserted between leaves
  }

  try {
    return JSON.stringify(msg);
  } catch (_e) {
    return null;
  }
}

module.exports = {
  REDACTION_MARKER,
  extractLeaves,
  collectLeaves,
  mapBodySpansToText,
  rewriteWithRedactions,
};
