"use strict";

// Unit tests for the MAIN-world network interceptor (inpage.js). Run with:
//   node --test
//   node --test --experimental-test-coverage
//
// inpage.js wires the page only in a real MAIN-world context and otherwise
// exports its provider recognizers, verdict channel, and fetch wrapper as pure
// factories. Node provides global Request/DOMException, so the fetch wrapper is
// exercised directly with a fake originalFetch and injected verdicts.

const test = require("node:test");
const assert = require("node:assert");

const {
  chatgpt,
  claude,
  providerFor,
  blockVerdict,
  safeParseJSON,
  makeVerdictChannel,
  makeFetchWrapper,
  install,
} = require("./inpage.js");

// --- safeParseJSON -----------------------------------------------------------

test("safeParseJSON returns the object or null (never throws)", () => {
  assert.deepStrictEqual(safeParseJSON('{"a":1}'), { a: 1 });
  assert.strictEqual(safeParseJSON("not json"), null);
});

// --- providerFor / blockVerdict ---------------------------------------------

test("providerFor maps known hosts and returns null otherwise", () => {
  assert.ok(providerFor("chatgpt.com"));
  assert.ok(providerFor("chat.openai.com"));
  assert.ok(providerFor("claude.ai"));
  assert.strictEqual(providerFor("example.com"), null);
});

test("blockVerdict is always a block", () => {
  const v = blockVerdict("why");
  assert.strictEqual(v.action, "block");
  assert.strictEqual(v.reason, "why");
});

// --- chatgpt provider --------------------------------------------------------

test("chatgpt.isSend recognizes conversation POSTs only", () => {
  const p = chatgpt();
  assert.ok(p.isSend("https://chatgpt.com/backend-api/conversation"));
  assert.ok(p.isSend("https://chatgpt.com/backend-api/f/conversation"));
  assert.ok(!p.isSend("https://chatgpt.com/backend-api/models"));
  assert.ok(!p.isSend("https://chatgpt.com/other"));
});

test("chatgpt.extract pulls the last user message's text parts", () => {
  const p = chatgpt();
  const obj = {
    messages: [
      { author: { role: "system" }, content: { parts: ["ignore"] } },
      { author: { role: "user" }, content: { parts: ["hello", "world"] } },
    ],
  };
  assert.strictEqual(p.extract(obj), "hello\nworld");
});

test("chatgpt.extract returns empty on null, missing messages, or no user turn", () => {
  const p = chatgpt();
  assert.strictEqual(p.extract(null), "");
  assert.strictEqual(p.extract({}), "");
  assert.strictEqual(
    p.extract({ messages: [{ author: { role: "assistant" }, content: { parts: ["x"] } }] }),
    ""
  );
  // Non-string parts are filtered out.
  assert.strictEqual(
    p.extract({ messages: [{ author: { role: "user" }, content: { parts: [1, 2] } }] }),
    ""
  );
});

test("chatgpt.rewrite swaps the last user turn's parts and fails closed on bad shape", () => {
  const p = chatgpt();
  const obj = { messages: [{ author: { role: "user" }, content: { parts: ["secret"] } }] };
  const out = p.rewrite(obj, "[REDACTED]");
  assert.deepStrictEqual(JSON.parse(out).messages[0].content.parts, ["[REDACTED]"]);
  assert.strictEqual(p.rewrite(null, "x"), null);
  assert.strictEqual(p.rewrite({}, "x"), null);
  assert.strictEqual(p.rewrite({ messages: [{ author: { role: "assistant" } }] }, "x"), null);
});

// --- claude provider ---------------------------------------------------------

test("claude.isSend recognizes completion endpoints", () => {
  const p = claude();
  assert.ok(p.isSend("https://claude.ai/api/x/completion"));
  assert.ok(p.isSend("https://claude.ai/api/append_message"));
  assert.ok(p.isSend("https://claude.ai/api/retry_completion"));
  assert.ok(!p.isSend("https://claude.ai/api/organizations"));
});

test("claude.extract and rewrite operate on the top-level prompt", () => {
  const p = claude();
  assert.strictEqual(p.extract({ prompt: "hi" }), "hi");
  assert.strictEqual(p.extract(null), "");
  assert.strictEqual(p.extract({ nope: 1 }), "");
  const out = p.rewrite({ prompt: "secret", other: 1 }, "[REDACTED]");
  assert.strictEqual(JSON.parse(out).prompt, "[REDACTED]");
  assert.strictEqual(p.rewrite(null, "x"), null);
  assert.strictEqual(p.rewrite({ nope: 1 }, "x"), null);
});

// --- makeFetchWrapper --------------------------------------------------------

// fakeFetch records its calls and returns a sentinel.
function fakeFetch() {
  const calls = [];
  const fn = (input, init) => {
    calls.push({ input, init });
    return Promise.resolve("FORWARDED");
  };
  fn.calls = calls;
  return fn;
}

const CGPT_URL = "https://chatgpt.com/backend-api/conversation";
function chatgptBody(text) {
  return JSON.stringify({
    messages: [{ author: { role: "user" }, content: { parts: [text] } }],
  });
}

test("fetch wrapper forwards non-POST and non-send requests untouched", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({ originalFetch: of, provider: chatgpt(), askVerdict: null });
  await wrap("https://chatgpt.com/backend-api/conversation", { method: "GET" });
  await wrap("https://chatgpt.com/backend-api/models", { method: "POST" });
  assert.strictEqual(of.calls.length, 2);
});

test("fetch wrapper forwards when classification throws (pre-identification)", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({ originalFetch: of, provider: chatgpt(), askVerdict: null });
  // A method that is not a string makes .toUpperCase() throw inside the try.
  await wrap(CGPT_URL, { method: 123 });
  assert.strictEqual(of.calls.length, 1, "unclassifiable request forwarded");
});

test("fetch wrapper FAILS CLOSED when a send cannot be constructed (C2)", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({ originalFetch: of, provider: chatgpt(), askVerdict: null });
  // A relative URL passes isSend (substring match) but new Request() rejects it
  // in this runtime — the wrapper must block, not forward.
  await assert.rejects(
    () => wrap("/backend-api/conversation", { method: "POST", body: "{}" }),
    (e) => e.name === "AbortError"
  );
  assert.strictEqual(of.calls.length, 0, "must not forward an uninspectable send");
});

test("fetch wrapper FAILS CLOSED on an in-scope send with a non-empty body but no extractable prompt (B2)", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    askVerdict: async () => blockVerdict("should not be called"),
  });
  // A non-trivial body from which we extract nothing = schema drift. Blocking,
  // not forwarding, is the fail-closed behavior.
  await assert.rejects(
    () => wrap(CGPT_URL, { method: "POST", body: JSON.stringify({ messages: [] }) }),
    (e) => e.name === "AbortError"
  );
  assert.strictEqual(of.calls.length, 0, "must not forward an uninspectable send");
});

test("fetch wrapper FAILS CLOSED when the provider's extract throws on a non-empty body (B2)", async () => {
  const of = fakeFetch();
  const throwingProvider = {
    isSend: () => true,
    extract() {
      throw new Error("boom");
    },
    rewrite: () => null,
  };
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: throwingProvider,
    askVerdict: async () => ({ action: "block" }),
  });
  // extract throws => prompt "" => but the body is non-empty => fail closed.
  await assert.rejects(
    () => wrap(CGPT_URL, { method: "POST", body: "{}" }),
    (e) => e.name === "AbortError"
  );
  assert.strictEqual(of.calls.length, 0);
});

test("fetch wrapper FAILS CLOSED when an in-scope send body is not JSON (B2)", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    askVerdict: async () => ({ action: "allow" }),
  });
  await assert.rejects(
    () => wrap(CGPT_URL, { method: "POST", body: "not json at all" }),
    (e) => e.name === "AbortError"
  );
  assert.strictEqual(of.calls.length, 0);
});

test("fetch wrapper forwards an in-scope send with a genuinely empty body", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    askVerdict: async () => ({ action: "block" }),
  });
  // Empty body carries nothing to inspect or leak; forwarding is correct.
  await wrap(CGPT_URL, { method: "POST", body: "" });
  assert.strictEqual(of.calls.length, 1);
});

test("fetch wrapper reads url/method from a Request-like input object", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    askVerdict: async () => ({ action: "allow" }),
  });
  // Pass a real Request as input with no init: url/method come from input.
  const input = new Request(CGPT_URL, { method: "POST", body: chatgptBody("hi") });
  await wrap(input);
  assert.strictEqual(of.calls.length, 1);
});

test("fetch wrapper blocks on a block verdict", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    askVerdict: async () => ({ action: "block", reason: "denied" }),
  });
  await assert.rejects(
    () => wrap(CGPT_URL, { method: "POST", body: chatgptBody("leak this") }),
    (e) => e.name === "AbortError" && /denied/.test(e.message)
  );
  assert.strictEqual(of.calls.length, 0);
});

test("fetch wrapper forwards the original request on allow", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    askVerdict: async () => ({ action: "allow" }),
  });
  const r = await wrap(CGPT_URL, { method: "POST", body: chatgptBody("hello") });
  assert.strictEqual(r, "FORWARDED");
  assert.strictEqual(of.calls.length, 1);
});

test("fetch wrapper rewrites the body on a redact verdict", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    askVerdict: async () => ({ action: "redact", redactedText: "hello [REDACTED]" }),
  });
  await wrap(CGPT_URL, { method: "POST", body: chatgptBody("hello secret") });
  assert.strictEqual(of.calls.length, 1);
  const forwarded = of.calls[0].input; // a Request
  const sentBody = JSON.parse(await forwarded.text());
  assert.deepStrictEqual(sentBody.messages[0].content.parts, ["hello [REDACTED]"]);
});

test("fetch wrapper FAILS CLOSED when a redact rewrite is unsafe", async () => {
  const of = fakeFetch();
  const wrap = makeFetchWrapper({
    originalFetch: of,
    provider: chatgpt(),
    // No redactedText string => rewrite input null => cannot redact.
    askVerdict: async () => ({ action: "redact" }),
  });
  await assert.rejects(
    () => wrap(CGPT_URL, { method: "POST", body: chatgptBody("hello secret") }),
    (e) => e.name === "AbortError"
  );
  assert.strictEqual(of.calls.length, 0);
});

// --- makeVerdictChannel ------------------------------------------------------

// fakeWindow captures the message listener and posted messages.
function fakeWindow() {
  const win = {
    _handler: null,
    posted: [],
    addEventListener(type, fn) {
      if (type === "message") this._handler = fn;
    },
    postMessage(msg, origin) {
      this.posted.push({ msg, origin });
    },
  };
  return win;
}

test("verdict channel resolves when a matching response arrives", async () => {
  const win = fakeWindow();
  const { askVerdict } = makeVerdictChannel(win, "https://x", "chatgpt.com", 1000);
  const p = askVerdict("hi");
  assert.strictEqual(win.posted.length, 1);
  const { id } = win.posted[0].msg;
  // Simulate the isolated world's reply.
  win._handler({ source: win, data: { __pfDir: "res", id, verdict: { action: "allow" } } });
  assert.strictEqual((await p).action, "allow");
});

test("verdict channel ignores foreign sources and non-res messages", async () => {
  const win = fakeWindow();
  const { askVerdict } = makeVerdictChannel(win, "https://x", "chatgpt.com", 40);
  const p = askVerdict("hi");
  const { id } = win.posted[0].msg;
  win._handler({ source: {}, data: { __pfDir: "res", id, verdict: { action: "allow" } } });
  win._handler({ source: win, data: { __pfDir: "req", id } });
  win._handler({ source: win, data: null });
  // None matched; the timeout fires and fails closed.
  assert.strictEqual((await p).action, "block");
});

test("verdict channel blocks with no-verdict when the reply omits one", async () => {
  const win = fakeWindow();
  const { askVerdict } = makeVerdictChannel(win, "https://x", "chatgpt.com", 1000);
  const p = askVerdict("hi");
  const { id } = win.posted[0].msg;
  win._handler({ source: win, data: { __pfDir: "res", id } }); // no verdict field
  const v = await p;
  assert.strictEqual(v.action, "block");
  assert.match(v.reason, /no verdict/);
});

// --- install -----------------------------------------------------------------

test("install wraps fetch on a configured host and is idempotent", () => {
  const realFetch = () => Promise.resolve("real");
  const win = {
    __promptFenceInpageInstalled: false,
    fetch: realFetch,
    addEventListener() {},
    postMessage() {},
  };
  const savedWindow = global.window;
  const savedLocation = global.location;
  const savedConsole = global.console;
  global.window = win;
  global.location = { hostname: "chatgpt.com", origin: "https://chatgpt.com" };
  global.console = { info() {} };
  try {
    install();
    assert.notStrictEqual(win.fetch, realFetch, "fetch was wrapped");
    const wrapped = win.fetch;
    install(); // second call is a no-op
    assert.strictEqual(win.fetch, wrapped);
  } finally {
    global.window = savedWindow;
    global.location = savedLocation;
    global.console = savedConsole;
  }
});

test("install leaves fetch untouched on an unconfigured host", () => {
  const realFetch = () => Promise.resolve("real");
  const win = { __promptFenceInpageInstalled: false, fetch: realFetch, addEventListener() {} };
  const savedWindow = global.window;
  const savedLocation = global.location;
  global.window = win;
  global.location = { hostname: "example.com", origin: "https://example.com" };
  try {
    install();
    assert.strictEqual(win.fetch, realFetch, "fetch untouched on unknown host");
  } finally {
    global.window = savedWindow;
    global.location = savedLocation;
  }
});
