"use strict";

// Unit tests for the pure MCP redaction helpers (redact.js). Run with:
//   node --test
//
// These exercise the byte-span -> code-unit mapping and in-place leaf rewriting
// that the MCP stdio wrapper uses to apply a `redact` verdict. The checker sees
// an OpenAI-shaped body whose `content` is the newline-joined concatenation of
// the request's string leaves, and returns redaction spans as *byte* offsets
// into that whole body. Every helper must fail closed (return null / empty) on
// any inconsistency so the caller blocks rather than forwarding a bad rewrite.

const test = require("node:test");
const assert = require("node:assert");

const {
  REDACTION_MARKER,
  extractLeaves,
  collectLeaves,
  mapBodySpansToText,
  rewriteWithRedactions,
} = require("./redact");

// The exact envelope the wrapper POSTs; byte offsets in a verdict are relative
// to the start of this whole body. Mirrors index.js/redact.js.
const PREFIX = '{"model":"unknown","messages":[{"role":"user","content":"';
const prefixBytes = Buffer.byteLength(PREFIX, "utf8");

// spanForSubstring builds a verdict-style {offset,len} (byte offsets into the
// POSTed body) covering the first occurrence of `needle` within the escaped
// content region of `text`. This is how a real checker would report a hit.
function spanForSubstring(text, needle) {
  const idx = text.indexOf(needle);
  assert.ok(idx >= 0, `needle ${JSON.stringify(needle)} not in text`);
  // Bytes of the escaped form of everything before the needle, and of the
  // needle itself. Because our test strings avoid characters whose JSON escape
  // differs from their raw form except where explicitly noted, escaping the
  // slice directly matches the body layout.
  const escBefore = JSON.stringify(text.slice(0, idx)).slice(1, -1);
  const escNeedle = JSON.stringify(needle).slice(1, -1);
  return {
    offset: prefixBytes + Buffer.byteLength(escBefore, "utf8"),
    len: Buffer.byteLength(escNeedle, "utf8"),
  };
}

// ---- extractLeaves ---------------------------------------------------------

test("extractLeaves: no params returns empty", () => {
  assert.deepStrictEqual(extractLeaves({}), []);
  assert.deepStrictEqual(extractLeaves(null), []);
  assert.deepStrictEqual(extractLeaves({ params: null }), []);
});

test("extractLeaves: tool-call arguments string leaves", () => {
  const msg = {
    params: { name: "search", arguments: { query: "find secrets", limit: "10" } },
  };
  const leaves = extractLeaves(msg);
  const values = leaves.map((l) => l.value).sort();
  assert.deepStrictEqual(values, ["10", "find secrets"]);
});

test("extractLeaves: skips name/uri/mimeType identifier keys", () => {
  const msg = {
    params: {
      arguments: {
        name: "should-be-skipped",
        uri: "file:///skip",
        mimeType: "text/plain",
        text: "keep me",
      },
    },
  };
  const values = extractLeaves(msg).map((l) => l.value);
  assert.deepStrictEqual(values, ["keep me"]);
});

test("extractLeaves: empty strings are not captured", () => {
  const msg = { params: { arguments: { a: "", b: "x" } } };
  const values = extractLeaves(msg).map((l) => l.value);
  assert.deepStrictEqual(values, ["x"]);
});

test("extractLeaves: falls back to params sweep when arguments empty", () => {
  const msg = { params: { promptText: "hello from prompt" } };
  const values = extractLeaves(msg).map((l) => l.value);
  assert.deepStrictEqual(values, ["hello from prompt"]);
});

test("extractLeaves: set() writes back in place", () => {
  const msg = { params: { arguments: { query: "old" } } };
  const [leaf] = extractLeaves(msg);
  leaf.set("new");
  assert.strictEqual(msg.params.arguments.query, "new");
});

test("extractLeaves: array elements captured with index set()", () => {
  const msg = { params: { arguments: { items: ["one", "two"] } } };
  const leaves = extractLeaves(msg);
  assert.deepStrictEqual(leaves.map((l) => l.value), ["one", "two"]);
  leaves[1].set("TWO");
  assert.strictEqual(msg.params.arguments.items[1], "TWO");
});

test("collectLeaves: respects depth bound (no capture past depth 8)", () => {
  // Build params.arguments nested deeper than the depth==8 cutoff.
  let deep = "too deep";
  for (let i = 0; i < 12; i++) deep = { next: deep };
  const out = [];
  collectLeaves(deep, out, 0, null, null);
  assert.strictEqual(out.length, 0, "deep string beyond bound must be dropped");
});

test("collectLeaves: bare top-level string has no container, not captured", () => {
  const out = [];
  collectLeaves("bare", out, 0, null, null);
  assert.strictEqual(out.length, 0);
});

// ---- mapBodySpansToText ----------------------------------------------------

test("mapBodySpansToText: single ASCII span maps to code units", () => {
  const text = "hello secret world";
  const span = spanForSubstring(text, "secret");
  const mapped = mapBodySpansToText(text, [span]);
  assert.deepStrictEqual(mapped, [{ s: 6, e: 12 }]);
  assert.strictEqual(text.slice(6, 12), "secret");
});

test("mapBodySpansToText: span across a newline join (2 leaves)", () => {
  // text is what join('\n') produces; the '\n' escapes to 2 bytes (\ + n).
  const text = "aaa\nbbb";
  const span = spanForSubstring(text, "bbb");
  const mapped = mapBodySpansToText(text, [span]);
  assert.deepStrictEqual(mapped, [{ s: 4, e: 7 }]);
  assert.strictEqual(text.slice(4, 7), "bbb");
});

test("mapBodySpansToText: multibyte UTF-8 (é) offsets", () => {
  // "café" — é is 2 bytes in UTF-8, 1 code unit. Redact "secret" after it.
  const text = "café secret";
  const span = spanForSubstring(text, "secret");
  const mapped = mapBodySpansToText(text, [span]);
  assert.strictEqual(text.slice(mapped[0].s, mapped[0].e), "secret");
});

test("mapBodySpansToText: astral emoji (surrogate pair) offsets", () => {
  // 😀 is 4 UTF-8 bytes and 2 JS code units. Redact "KEY" after it.
  const text = "😀 KEY here";
  const span = spanForSubstring(text, "KEY");
  const mapped = mapBodySpansToText(text, [span]);
  assert.strictEqual(text.slice(mapped[0].s, mapped[0].e), "KEY");
});

test("mapBodySpansToText: span covering the emoji itself", () => {
  const text = "x😀y";
  const span = spanForSubstring(text, "😀");
  const mapped = mapBodySpansToText(text, [span]);
  // 😀 occupies code units [1,3).
  assert.deepStrictEqual(mapped, [{ s: 1, e: 3 }]);
  assert.strictEqual(text.slice(1, 3), "😀");
});

test("mapBodySpansToText: zero-length span is skipped", () => {
  const text = "abc";
  const mapped = mapBodySpansToText(text, [{ offset: prefixBytes, len: 0 }]);
  assert.deepStrictEqual(mapped, []);
});

test("mapBodySpansToText: negative-length span fails closed", () => {
  const text = "abc";
  assert.strictEqual(mapBodySpansToText(text, [{ offset: prefixBytes + 2, len: -1 }]), null);
});

test("mapBodySpansToText: span before content (into prefix) fails closed", () => {
  const text = "abc";
  assert.strictEqual(mapBodySpansToText(text, [{ offset: prefixBytes - 1, len: 2 }]), null);
});

test("mapBodySpansToText: span past content (into suffix) fails closed", () => {
  const text = "abc";
  const escBytes = Buffer.byteLength(JSON.stringify(text).slice(1, -1), "utf8");
  assert.strictEqual(
    mapBodySpansToText(text, [{ offset: prefixBytes, len: escBytes + 1 }]),
    null
  );
});

test("mapBodySpansToText: non-numeric offset/len fails closed", () => {
  const text = "abc";
  assert.strictEqual(mapBodySpansToText(text, [{ offset: "0", len: 1 }]), null);
  assert.strictEqual(mapBodySpansToText(text, [{ offset: 0, len: null }]), null);
  assert.strictEqual(mapBodySpansToText(text, [null]), null);
});

test("mapBodySpansToText: offset landing mid-escape fails closed", () => {
  // "\n" escapes to two bytes (\ then n). An offset pointing at the 'n' byte is
  // mid-escape and must be rejected rather than snapping to the char start.
  const text = "a\nb";
  // esc = "a\\nb": bytes are  a(0) \(1) n(2) b(3). The '\n' char starts at
  // esc byte 1; esc byte 2 is interior. Point a span start there.
  const midEscapeOffset = prefixBytes + 2;
  assert.strictEqual(
    mapBodySpansToText(text, [{ offset: midEscapeOffset, len: 1 }]),
    null
  );
});

test("mapBodySpansToText: offset landing mid-multibyte-char fails closed", () => {
  // é is 2 UTF-8 bytes; a span starting on its 2nd byte is mid-char.
  const text = "aéb";
  // esc = "aéb"; bytes: a(0) é(1,2) b(3). Interior byte is at esc offset 2.
  const midCharOffset = prefixBytes + 2;
  assert.strictEqual(
    mapBodySpansToText(text, [{ offset: midCharOffset, len: 1 }]),
    null
  );
});

test("mapBodySpansToText: multiple spans map independently", () => {
  const text = "AAA BBB CCC";
  const spans = [spanForSubstring(text, "AAA"), spanForSubstring(text, "CCC")];
  const mapped = mapBodySpansToText(text, spans);
  assert.deepStrictEqual(mapped, [{ s: 0, e: 3 }, { s: 8, e: 11 }]);
});

// ---- rewriteWithRedactions -------------------------------------------------

// buildMsg makes a tool-call message with the given argument strings and
// returns { msg, leaves, text } exactly as index.js derives them.
function buildMsg(args) {
  const msg = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "t", arguments: args } };
  const leaves = extractLeaves(msg);
  const text = leaves.map((l) => l.value).join("\n");
  return { msg, leaves, text };
}

test("rewriteWithRedactions: null/empty spans fail closed", () => {
  const { msg, leaves, text } = buildMsg({ q: "hello" });
  assert.strictEqual(rewriteWithRedactions(msg, leaves, text, []), null);
  assert.strictEqual(rewriteWithRedactions(msg, leaves, text, null), null);
});

test("rewriteWithRedactions: single-leaf redaction replaces the span", () => {
  const { msg, leaves, text } = buildMsg({ q: "my secret token" });
  const span = spanForSubstring(text, "secret");
  const out = rewriteWithRedactions(msg, leaves, text, [span]);
  assert.ok(out !== null);
  const parsed = JSON.parse(out);
  assert.strictEqual(parsed.params.arguments.q, "my " + REDACTION_MARKER + " token");
});

test("rewriteWithRedactions: span in the second leaf only", () => {
  // Two leaves joined by "\n"; redact something in the second.
  const { msg, leaves, text } = buildMsg({ a: "harmless", b: "leak PASSWORD now" });
  // leaves order follows Object.keys: a, b.
  const span = spanForSubstring(text, "PASSWORD");
  const out = rewriteWithRedactions(msg, leaves, text, [span]);
  const parsed = JSON.parse(out);
  assert.strictEqual(parsed.params.arguments.a, "harmless");
  assert.strictEqual(parsed.params.arguments.b, "leak " + REDACTION_MARKER + " now");
});

test("rewriteWithRedactions: span straddling two leaves marks both", () => {
  // Leaves "abc" and "def" join to "abc\ndef". A span covering "c\nd" overlaps
  // both leaves (the '\n' is the join, not part of any leaf). Each leaf gets a
  // marker for its overlapped part.
  const { msg, leaves, text } = buildMsg({ a: "abc", b: "def" });
  assert.strictEqual(text, "abc\ndef");
  // Cover code units 2..5 => "c\nd".
  const escBefore = JSON.stringify(text.slice(0, 2)).slice(1, -1); // "ab"
  const escSpan = JSON.stringify(text.slice(2, 5)).slice(1, -1); // "c\nd"
  const span = {
    offset: prefixBytes + Buffer.byteLength(escBefore, "utf8"),
    len: Buffer.byteLength(escSpan, "utf8"),
  };
  const out = rewriteWithRedactions(msg, leaves, text, [span]);
  const parsed = JSON.parse(out);
  assert.strictEqual(parsed.params.arguments.a, "ab" + REDACTION_MARKER);
  assert.strictEqual(parsed.params.arguments.b, REDACTION_MARKER + "ef");
});

test("rewriteWithRedactions: multiple spans in one leaf, right-to-left splice", () => {
  const { msg, leaves, text } = buildMsg({ q: "AAA mid BBB" });
  const spans = [spanForSubstring(text, "AAA"), spanForSubstring(text, "BBB")];
  const out = rewriteWithRedactions(msg, leaves, text, spans);
  const parsed = JSON.parse(out);
  assert.strictEqual(
    parsed.params.arguments.q,
    REDACTION_MARKER + " mid " + REDACTION_MARKER
  );
});

test("rewriteWithRedactions: emoji-adjacent redaction preserves emoji", () => {
  const { msg, leaves, text } = buildMsg({ q: "😀 SECRET 🎉" });
  const span = spanForSubstring(text, "SECRET");
  const out = rewriteWithRedactions(msg, leaves, text, [span]);
  const parsed = JSON.parse(out);
  assert.strictEqual(parsed.params.arguments.q, "😀 " + REDACTION_MARKER + " 🎉");
});

test("rewriteWithRedactions: mid-char span fails closed (returns null)", () => {
  const { msg, leaves, text } = buildMsg({ q: "aéb" });
  const midCharOffset = prefixBytes + 2; // interior byte of é
  const out = rewriteWithRedactions(msg, leaves, text, [{ offset: midCharOffset, len: 1 }]);
  assert.strictEqual(out, null);
});

test("rewriteWithRedactions: out-of-range span fails closed and does not mutate", () => {
  const { msg, leaves, text } = buildMsg({ q: "hello" });
  const before = msg.params.arguments.q;
  const out = rewriteWithRedactions(msg, leaves, text, [{ offset: prefixBytes - 5, len: 3 }]);
  assert.strictEqual(out, null);
  assert.strictEqual(msg.params.arguments.q, before, "msg must be untouched on fail-closed");
});

test("rewriteWithRedactions: content requiring JSON escaping stays valid", () => {
  // A quote inside a leaf escapes to 2 bytes; redaction must still yield valid
  // JSON that round-trips.
  const { msg, leaves, text } = buildMsg({ q: 'say "SECRET" loud' });
  const span = spanForSubstring(text, "SECRET");
  const out = rewriteWithRedactions(msg, leaves, text, [span]);
  const parsed = JSON.parse(out); // must not throw
  assert.strictEqual(parsed.params.arguments.q, 'say "' + REDACTION_MARKER + '" loud');
});
