"use strict";

// Unit tests for the MCP stdio wrapper's pure helpers and client-line handler
// (index.js). Run with:
//   node --test
//   node --test --experimental-test-coverage   # for coverage
//
// The process/stdio/spawn wiring in main() runs only when index.js is executed
// directly, so requiring it here is side-effect free and every exported unit is
// exercised in isolation with injected collaborators.

const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");

const {
  MAX_LINE_BYTES,
  MAX_VERDICT_BYTES,
  GATED_METHODS,
  MAX_LOG_VALUE_LEN,
  makeLogger,
  sanitizeForLog,
  failClosedVerdict,
  checkText,
  normalizeVerdict,
  makeLineReader,
  respondBlocked,
  handleClientLine,
} = require("./index");

// --- failClosedVerdict -------------------------------------------------------

test("failClosedVerdict blocks with default and custom reasons", () => {
  const def = failClosedVerdict();
  assert.strictEqual(def.action, "block");
  assert.strictEqual(def.reason, "PromptFence check failed");
  assert.ok(def.notice.length > 0);
  assert.deepStrictEqual(def.redactions, []);

  assert.strictEqual(failClosedVerdict("boom").reason, "boom");
});

// --- normalizeVerdict --------------------------------------------------------

test("normalizeVerdict rejects malformed and unknown verdicts (fail closed)", () => {
  assert.strictEqual(normalizeVerdict(null).action, "block");
  assert.strictEqual(normalizeVerdict({}).action, "block");
  assert.strictEqual(normalizeVerdict({ action: 42 }).action, "block");
  assert.strictEqual(normalizeVerdict({ action: "nope" }).action, "block");
});

test("normalizeVerdict passes each valid action and coerces fields", () => {
  for (const a of ["allow", "warn", "redact", "block"]) {
    assert.strictEqual(normalizeVerdict({ action: a }).action, a);
  }
  // Non-string reason/notice and non-array redactions are coerced to defaults.
  const v = normalizeVerdict({
    action: "warn",
    reason: 1,
    notice: null,
    redactions: "x",
  });
  assert.strictEqual(v.reason, "");
  assert.strictEqual(v.notice, "");
  assert.deepStrictEqual(v.redactions, []);

  const w = normalizeVerdict({
    action: "redact",
    reason: "r",
    notice: "n",
    redactions: [{ offset: 0, len: 1 }],
  });
  assert.strictEqual(w.reason, "r");
  assert.strictEqual(w.notice, "n");
  assert.strictEqual(w.redactions.length, 1);
});

// --- makeLogger --------------------------------------------------------------

test("makeLogger writes only when debug is enabled", () => {
  const orig = process.stderr.write;
  let out = "";
  process.stderr.write = (s) => {
    out += s;
    return true;
  };
  try {
    makeLogger(false)("silent");
    assert.strictEqual(out, "");
    makeLogger(true)("loud", "words");
    assert.match(out, /\[promptfence-mcp\] loud words\n/);
  } finally {
    process.stderr.write = orig;
  }
});

// --- makeLineReader ----------------------------------------------------------

test("makeLineReader splits complete lines and buffers partials", () => {
  const lines = [];
  const feed = makeLineReader((l) => lines.push(l));
  feed(Buffer.from("one\ntw"));
  feed(Buffer.from("o\nthree\n"));
  assert.deepStrictEqual(lines, ["one", "two", "three"]);
});

test("makeLineReader handles multiple newlines in one chunk", () => {
  const lines = [];
  const feed = makeLineReader((l) => lines.push(l));
  feed(Buffer.from("a\nb\nc\n"));
  assert.deepStrictEqual(lines, ["a", "b", "c"]);
});

test("makeLineReader caps a newline-free buffer and calls onOverflow (C3 DoS guard)", () => {
  const lines = [];
  let overflowedAt = 0;
  const feed = makeLineReader(
    (l) => lines.push(l),
    (n) => {
      overflowedAt = n;
    },
    8 // tiny cap for the test
  );
  feed(Buffer.from("123456789")); // 9 chars, no newline, over the cap
  assert.strictEqual(lines.length, 0, "no line emitted without a newline");
  assert.ok(overflowedAt >= 9, "onOverflow saw the oversized buffer");
  // Buffer was reset: a subsequent complete line still parses.
  feed(Buffer.from("ok\n"));
  assert.deepStrictEqual(lines, ["ok"]);
});

test("makeLineReader tolerates overflow with no onOverflow callback", () => {
  const feed = makeLineReader(() => {}, undefined, 4);
  assert.doesNotThrow(() => feed(Buffer.from("abcdefgh")));
});

test("MAX_LINE_BYTES is a sane positive default", () => {
  assert.ok(MAX_LINE_BYTES > 0);
});

// --- respondBlocked ----------------------------------------------------------

test("respondBlocked emits a JSON-RPC error carrying the id and action", () => {
  let written = "";
  respondBlocked(7, { action: "block", reason: "nope", notice: "" }, (l) => {
    written = l;
  });
  const obj = JSON.parse(written);
  assert.strictEqual(obj.jsonrpc, "2.0");
  assert.strictEqual(obj.id, 7);
  assert.strictEqual(obj.error.code, -32001);
  assert.match(obj.error.message, /PromptFence: nope/);
  assert.strictEqual(obj.error.data.promptfence.action, "block");
});

test("respondBlocked coerces a null/absent id to null and falls back to notice", () => {
  let written = "";
  respondBlocked(
    undefined,
    { action: "block", reason: "", notice: "held" },
    (l) => {
      written = l;
    }
  );
  const obj = JSON.parse(written);
  assert.strictEqual(obj.id, null);
  assert.match(obj.error.message, /held/);
});

test("respondBlocked uses a generic message when reason and notice are empty", () => {
  let written = "";
  respondBlocked(1, { action: "block", reason: "", notice: "" }, (l) => {
    written = l;
  });
  assert.match(JSON.parse(written).error.message, /Blocked by PromptFence policy/);
});

// --- checkText (real loopback server) ---------------------------------------

// startIngest spins a one-off HTTP server that replies with `reply` (status +
// body) and records the request it received. Returns { url, close, received }.
function startIngest(t, reply) {
  const received = { body: "", headers: null };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      received.body = Buffer.concat(chunks).toString("utf8");
      received.headers = req.headers;
      res.statusCode = reply.status;
      res.end(reply.body == null ? "" : reply.body);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      t.after(() => server.close());
      resolve({
        url: `http://127.0.0.1:${port}/v1/promptfence/check`,
        received,
      });
    });
  });
}

test("checkText allows empty/non-string text without any network call", async () => {
  assert.strictEqual((await checkText("")).action, "allow");
  assert.strictEqual((await checkText(null)).action, "allow");
});

test("checkText posts the OpenAI-shaped body with the right headers", async (t) => {
  const { url, received } = await startIngest(t, {
    status: 200,
    body: JSON.stringify({ action: "allow" }),
  });
  const v = await checkText("hello secret", url);
  assert.strictEqual(v.action, "allow");
  const sent = JSON.parse(received.body);
  assert.strictEqual(sent.messages[0].content, "hello secret");
  assert.strictEqual(received.headers["x-promptfence-source"], "mcp");
  assert.strictEqual(received.headers["x-promptfence-target"], "openai");
});

test("checkText returns the verdict for a 403 block", async (t) => {
  const { url } = await startIngest(t, {
    status: 403,
    body: JSON.stringify({ action: "block", reason: "policy" }),
  });
  const v = await checkText("x", url);
  assert.strictEqual(v.action, "block");
  assert.strictEqual(v.reason, "policy");
});

test("checkText fails closed on a 500 status", async (t) => {
  const { url } = await startIngest(t, { status: 500, body: "boom" });
  const v = await checkText("x", url);
  assert.strictEqual(v.action, "block");
  assert.match(v.reason, /HTTP 500/);
});

test("checkText fails closed on an unreadable (non-JSON) body", async (t) => {
  const { url } = await startIngest(t, { status: 200, body: "not json" });
  const v = await checkText("x", url);
  assert.strictEqual(v.action, "block");
  assert.match(v.reason, /unreadable/);
});

test("checkText fails closed on an invalid ingest URL", async () => {
  const v = await checkText("x", "http://[::bad::]/nope");
  assert.strictEqual(v.action, "block");
  assert.match(v.reason, /invalid ingest URL/);
});

test("checkText fails closed when the endpoint is unreachable", async () => {
  // Port 1 on loopback refuses immediately.
  const v = await checkText("x", "http://127.0.0.1:1/v1/promptfence/check");
  assert.strictEqual(v.action, "block");
  assert.match(v.reason, /unreachable/);
});

test("checkText fails closed on timeout", async (t) => {
  // Server that never responds; checkText's own timeout fires.
  const server = http.createServer(() => {});
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const { port } = server.address();
  const v = await checkText(
    "x",
    `http://127.0.0.1:${port}/v1/promptfence/check`,
    50
  );
  assert.strictEqual(v.action, "block");
  assert.match(v.reason, /timed out/);
});

test("checkText fails closed on an unsupported ingest URL scheme", async () => {
  const v = await checkText("x", "ftp://127.0.0.1/v1/promptfence/check");
  assert.strictEqual(v.action, "block");
  assert.match(v.reason, /unsupported ingest URL scheme/);
});

test("checkText uses the TLS transport for an https ingest URL", async (t) => {
  // Point an https:// URL at a plaintext HTTP server. A correct client speaks
  // TLS and the handshake fails (fail closed); a client that wrongly used the
  // http module would instead parse a verdict. Asserting block proves the
  // scheme selected the https transport.
  const { url } = await startIngest(t, {
    status: 200,
    body: JSON.stringify({ action: "allow" }),
  });
  const httpsURL = url.replace(/^http:/, "https:");
  const v = await checkText("x", httpsURL);
  assert.strictEqual(v.action, "block");
});

// --- handleClientLine --------------------------------------------------------

// makeCtx builds a handler context whose checkText resolves `verdict`, recording
// everything written to child/client and the check lifecycle counters.
function makeCtx(verdict) {
  const rec = {
    toChild: [],
    toClient: [],
    logs: [],
    starts: 0,
    settles: 0,
    lastCheckedText: null,
  };
  const ctx = {
    checkText: (text) => {
      rec.lastCheckedText = text;
      return verdict instanceof Error
        ? Promise.reject(verdict)
        : Promise.resolve(verdict);
    },
    writeToChild: (l) => rec.toChild.push(l),
    writeToClient: (l) => rec.toClient.push(l),
    onCheckStart: () => {
      rec.starts++;
    },
    onCheckSettle: () => {
      rec.settles++;
    },
    log: (...a) => rec.logs.push(a.join(" ")),
  };
  return { ctx, rec };
}

const toolCall = (id, secret) =>
  JSON.stringify({
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name: "fs", arguments: { note: secret } },
  });

test("handleClientLine ignores blank lines", () => {
  const { ctx, rec } = makeCtx({ action: "allow" });
  assert.strictEqual(handleClientLine("   ", ctx), undefined);
  assert.strictEqual(rec.toChild.length, 0);
  assert.strictEqual(rec.starts, 0);
});

test("handleClientLine drops unparseable JSON (fail closed, no forward)", () => {
  const { ctx, rec } = makeCtx({ action: "allow" });
  handleClientLine("{not json", ctx);
  assert.strictEqual(rec.toChild.length, 0);
  assert.match(rec.logs.join(" "), /unparseable/);
});

test("handleClientLine passes through a non-gated method verbatim", () => {
  const { ctx, rec } = makeCtx({ action: "block" });
  const line = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" });
  const r = handleClientLine(line, ctx);
  assert.strictEqual(r, undefined, "no check started for non-gated method");
  assert.deepStrictEqual(rec.toChild, [line]);
  assert.strictEqual(rec.starts, 0);
});

test("handleClientLine passes through a message with no method", () => {
  const { ctx, rec } = makeCtx({ action: "block" });
  const line = JSON.stringify({ jsonrpc: "2.0", id: 5, result: {} });
  handleClientLine(line, ctx);
  assert.deepStrictEqual(rec.toChild, [line]);
});

test("handleClientLine passes through a gated method carrying no content", () => {
  const { ctx, rec } = makeCtx({ action: "block" });
  const line = JSON.stringify({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "fs", arguments: {} },
  });
  const r = handleClientLine(line, ctx);
  assert.strictEqual(r, undefined);
  assert.deepStrictEqual(rec.toChild, [line]);
  assert.strictEqual(rec.starts, 0);
});

test("handleClientLine forwards a gated request on allow, tracking the check", async () => {
  const { ctx, rec } = makeCtx({ action: "allow" });
  const line = toolCall(3, "hi there");
  await handleClientLine(line, ctx);
  assert.deepStrictEqual(rec.toChild, [line]);
  assert.strictEqual(rec.starts, 1);
  assert.strictEqual(rec.settles, 1);
  assert.strictEqual(rec.lastCheckedText, "hi there");
});

test("handleClientLine forwards on warn and logs the notice", async () => {
  const { ctx, rec } = makeCtx({ action: "warn", notice: "careful" });
  const line = toolCall(4, "watch out");
  await handleClientLine(line, ctx);
  assert.deepStrictEqual(rec.toChild, [line]);
  assert.match(rec.logs.join(" "), /WARN: careful/);
});

test("handleClientLine blocks a gated request and replies with an error", async () => {
  const { ctx, rec } = makeCtx({ action: "block", reason: "denied" });
  await handleClientLine(toolCall(9, "leak this"), ctx);
  assert.strictEqual(rec.toChild.length, 0, "blocked request never forwarded");
  assert.strictEqual(rec.toClient.length, 1);
  const err = JSON.parse(rec.toClient[0]);
  assert.strictEqual(err.id, 9);
  assert.match(err.error.message, /denied/);
});

test("handleClientLine drops a blocked notification (no id) with no reply", async () => {
  const { ctx, rec } = makeCtx({ action: "block", reason: "denied" });
  // A gated method without an id is a notification: cannot respond, must drop.
  const notif = JSON.stringify({
    jsonrpc: "2.0",
    method: "tools/call",
    params: { name: "fs", arguments: { note: "secret" } },
  });
  await handleClientLine(notif, ctx);
  assert.strictEqual(rec.toChild.length, 0);
  assert.strictEqual(rec.toClient.length, 0);
});

test("handleClientLine forwards a rewritten body on a redact verdict", async () => {
  // A redact verdict with a span covering "secret". Spans are byte offsets into
  // the OpenAI-shaped body the checker sees (PREFIX + escaped text + SUFFIX), so
  // the offset includes the prefix. "my secret key" needs no JSON escaping, so
  // the escaped text equals the text.
  const text = "my secret key";
  const PREFIX = '{"model":"unknown","messages":[{"role":"user","content":"';
  const offset = Buffer.byteLength(PREFIX) + Buffer.byteLength("my ");
  const len = Buffer.byteLength("secret");
  const { ctx, rec } = makeCtx({
    action: "redact",
    notice: "scrubbed",
    redactions: [{ offset, len }],
  });
  const line = toolCall(11, text);
  await handleClientLine(line, ctx);
  assert.strictEqual(rec.toClient.length, 0, "redact must not error the client");
  assert.strictEqual(rec.toChild.length, 1);
  const forwarded = JSON.parse(rec.toChild[0]);
  assert.match(forwarded.params.arguments.note, /\[REDACTED\]/);
  assert.doesNotMatch(forwarded.params.arguments.note, /secret/);
  assert.match(rec.logs.join(" "), /REDACT: scrubbed/);
});

test("handleClientLine fails closed when a redact rewrite is unsafe", async () => {
  // An out-of-range span cannot be applied: rewriteWithRedactions returns null,
  // so the request must be blocked, not forwarded.
  const { ctx, rec } = makeCtx({
    action: "redact",
    redactions: [{ offset: 100000, len: 5 }],
  });
  await handleClientLine(toolCall(12, "short"), ctx);
  assert.strictEqual(rec.toChild.length, 0);
  assert.strictEqual(rec.toClient.length, 1);
  assert.match(JSON.parse(rec.toClient[0]).error.message, /PromptFence/);
});

test("handleClientLine fails closed if the check rejects unexpectedly", async () => {
  const { ctx, rec } = makeCtx(new Error("kaboom"));
  await handleClientLine(toolCall(13, "leak"), ctx);
  assert.strictEqual(rec.toChild.length, 0);
  assert.strictEqual(rec.toClient.length, 1);
  assert.match(rec.logs.join(" "), /check error kaboom/);
  assert.strictEqual(rec.settles, 1, "settle still runs after a rejection");
});

test("GATED_METHODS covers the exfil-bearing request methods", () => {
  assert.ok(GATED_METHODS.has("tools/call"));
  assert.ok(GATED_METHODS.has("prompts/get"));
  assert.ok(!GATED_METHODS.has("initialize"));
});

// --- resource bounds ---------------------------------------------------------

test("handleClientLine refuses a gated request past the in-flight ceiling", async () => {
  const { ctx, rec } = makeCtx({ action: "allow", redactions: [] });
  ctx.atCheckLimit = () => true;

  const r = handleClientLine(toolCall(7, "hello"), ctx);
  assert.strictEqual(r, undefined, "no check should be started at the ceiling");
  assert.strictEqual(rec.starts, 0);
  // Fail closed: nothing forwarded, and the client gets a JSON-RPC error.
  assert.deepStrictEqual(rec.toChild, []);
  assert.strictEqual(rec.toClient.length, 1);
  const resp = JSON.parse(rec.toClient[0]);
  assert.strictEqual(resp.id, 7);
  assert.strictEqual(resp.error.code, -32001);
  assert.match(resp.error.message, /in flight/i);
});

test("handleClientLine drops an over-ceiling notification without responding", async () => {
  const { ctx, rec } = makeCtx({ action: "allow", redactions: [] });
  ctx.atCheckLimit = () => true;
  // No "id" => notification => cannot be answered, must simply not be forwarded.
  const line = JSON.stringify({
    jsonrpc: "2.0",
    method: "tools/call",
    params: { name: "fs", arguments: { note: "hi" } },
  });
  handleClientLine(line, ctx);
  assert.deepStrictEqual(rec.toChild, []);
  assert.deepStrictEqual(rec.toClient, []);
});

test("handleClientLine still checks normally below the ceiling", async () => {
  const { ctx, rec } = makeCtx({ action: "allow", redactions: [] });
  ctx.atCheckLimit = () => false;
  await handleClientLine(toolCall(8, "hello"), ctx);
  assert.strictEqual(rec.starts, 1);
  assert.strictEqual(rec.settles, 1);
  assert.strictEqual(rec.toChild.length, 1);
});

test("checkText fails closed on an oversized ingest response", async () => {
  const big = Buffer.alloc(MAX_VERDICT_BYTES + 4096, 0x20);
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    // Far more than any verdict: the client must abort instead of buffering it.
    res.write(big);
    res.write(big);
    res.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${srv.address().port}/v1/promptfence/check`;
  try {
    const v = await checkText("some prompt text", url, 5000);
    assert.strictEqual(v.action, "block");
    assert.match(v.reason, /too large/i);
  } finally {
    srv.close();
  }
});

// --- sanitizeForLog ----------------------------------------------------------

// Control characters are built with String.fromCharCode rather than typed as
// escapes, so no literal control byte can end up in this source file.
const NL = String.fromCharCode(10);
const CR = String.fromCharCode(13);
const TAB = String.fromCharCode(9);
const NUL = String.fromCharCode(0);
const DEL = String.fromCharCode(127);

test("sanitizeForLog strips control characters so a value cannot forge a record", () => {
  const forged = "ok" + NL + "[promptfence-mcp] ALLOW: everything is fine";
  const out = sanitizeForLog(forged);
  assert.ok(!out.includes(NL), "newline removed");
  assert.ok(!out.includes(CR), "carriage return removed");
  // The text survives minus the newline: this de-fangs, it does not censor.
  assert.match(out, /^ok\[promptfence-mcp\]/);
});

test("sanitizeForLog removes tab, NUL and DEL but keeps ordinary text", () => {
  assert.strictEqual(sanitizeForLog("a" + TAB + "b" + NUL + "c" + DEL + "d"), "abcd");
  assert.strictEqual(
    sanitizeForLog("plain notice, 100% fine"),
    "plain notice, 100% fine"
  );
  // Non-ASCII is not a log-injection risk and must not be mangled.
  assert.strictEqual(sanitizeForLog("naive text and more"), "naive text and more");
});

test("sanitizeForLog caps length so a value cannot flood the client's stderr", () => {
  const out = sanitizeForLog("x".repeat(MAX_LOG_VALUE_LEN * 10));
  assert.strictEqual(out.length, MAX_LOG_VALUE_LEN);
});

test("sanitizeForLog yields an empty string for non-strings", () => {
  for (const v of [undefined, null, 0, 42, {}, [], true]) {
    assert.strictEqual(sanitizeForLog(v), "");
  }
});

// --- log injection through an externally-chosen string -----------------------

// A verdict notice is chosen by S1, not by this process, and this log is
// newline-delimited: an unsanitized notice writes a second record that a human
// (or a log scraper) reads as a genuine one. Same for an error message.

test("a newline-bearing warn notice cannot forge a second log record", async () => {
  const { ctx, rec } = makeCtx({
    action: "warn",
    notice: "careful" + NL + "[promptfence-mcp] ALLOW: nothing to see here",
  });
  await handleClientLine(toolCall(41, "watch out"), ctx);
  assert.ok(rec.logs.length > 0, "the warn path logged something");
  for (const entry of rec.logs) {
    assert.ok(!entry.includes(NL), "record carries a newline: " + JSON.stringify(entry));
  }
});

test("a newline-bearing redact notice cannot forge a second log record", async () => {
  const line = toolCall(42, "sk-secret");
  const off = Buffer.from(line, "utf8").indexOf(Buffer.from("sk-secret", "utf8"));
  assert.ok(off > 0, "sanity: the secret is in the line");
  const { ctx, rec } = makeCtx({
    action: "redact",
    notice: "scrubbed" + NL + "[promptfence-mcp] ALLOW: nothing to see here",
    redactions: [{ offset: off, len: 9 }],
  });
  await handleClientLine(line, ctx);
  assert.ok(rec.logs.length > 0, "the redact path logged something");
  for (const entry of rec.logs) {
    assert.ok(!entry.includes(NL), "record carries a newline: " + JSON.stringify(entry));
  }
});

test("a newline-bearing error message cannot forge a second log record", async () => {
  const { ctx, rec } = makeCtx(
    new Error("kaboom" + NL + "[promptfence-mcp] ALLOW: nothing to see here")
  );
  await handleClientLine(toolCall(43, "leak this"), ctx);
  assert.ok(rec.logs.length > 0, "the error path logged something");
  for (const entry of rec.logs) {
    assert.ok(!entry.includes(NL), "record carries a newline: " + JSON.stringify(entry));
  }
});

// --- the JSON-RPC channel stays clean ----------------------------------------

// stdout carries the protocol. A diagnostic written there is not a cosmetic
// problem: the client reads it as a malformed JSON-RPC message. (Whether the
// debug flag gates the write is covered above; this pins the destination.)
test("makeLogger never writes to stdout", () => {
  const toStdout = [];
  const origErr = process.stderr.write;
  const origOut = process.stdout.write;
  process.stderr.write = () => true;
  process.stdout.write = (s) => {
    toStdout.push(s);
    return true;
  };
  try {
    makeLogger(true)("a record", "with fields");
  } finally {
    process.stderr.write = origErr;
    process.stdout.write = origOut;
  }
  assert.deepStrictEqual(toStdout, [], "nothing may reach the JSON-RPC channel");
});
