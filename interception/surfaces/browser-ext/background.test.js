"use strict";

// Unit tests for the PromptFence MV3 service worker's verdict logic
// (background.js). Run with:
//   node --test
//   node --test --experimental-test-coverage
//
// background.js registers its chrome.runtime listener only in an extension
// context and otherwise exports its pure units, so requiring it here is side
// effect free. Network access is stubbed via a fake global.fetch.

const test = require("node:test");
const assert = require("node:assert");

const {
  REDACTION_PLACEHOLDER,
  failClosed,
  targetForHost,
  checkPrompt,
  redactPromptFromBody,
  safeParseVerdict,
  onPfCheck,
} = require("./background");

// byteOffsetOf returns the UTF-8 byte offset of `needle` within `haystack` — the
// coordinate system the server uses for redaction spans.
function byteOffsetOf(haystack, needle) {
  return Buffer.from(haystack, "utf8").indexOf(Buffer.from(needle, "utf8"));
}

// bodyFor mirrors the exact JSON checkPrompt/redactPromptFromBody build.
function bodyFor(content) {
  return JSON.stringify({ model: "unknown", messages: [{ role: "user", content }] });
}

// withFetch installs a fake global.fetch for the duration of fn.
async function withFetch(impl, fn) {
  const orig = global.fetch;
  global.fetch = impl;
  try {
    return await fn();
  } finally {
    global.fetch = orig;
  }
}

// fakeResponse builds a minimal Response-like object.
function fakeResponse(status, jsonValue, opts) {
  return {
    status,
    json: async () => {
      if (opts && opts.throwOnJson) throw new Error("bad json");
      return jsonValue;
    },
  };
}

// --- failClosed --------------------------------------------------------------

test("failClosed always blocks and carries a fresh object", () => {
  const a = failClosed();
  assert.strictEqual(a.action, "block");
  assert.strictEqual(a.reason, "PromptFence check failed");
  assert.deepStrictEqual(a.redactions, []);
  assert.strictEqual(failClosed("why").reason, "why");
  assert.notStrictEqual(failClosed(), failClosed(), "returns a fresh object");
});

// --- targetForHost -----------------------------------------------------------

test("targetForHost maps known hosts and omits unknown/empty", () => {
  assert.strictEqual(targetForHost("chatgpt.com"), "openai");
  assert.strictEqual(targetForHost("chat.openai.com"), "openai");
  assert.strictEqual(targetForHost("claude.ai"), "anthropic");
  assert.strictEqual(targetForHost("gemini.google.com"), null);
  assert.strictEqual(targetForHost(""), null);
  assert.strictEqual(targetForHost(null), null);
});

// --- redactPromptFromBody: validation ---------------------------------------

test("redactPromptFromBody rejects non-array / empty / malformed spans", () => {
  const body = bodyFor("hello");
  assert.strictEqual(redactPromptFromBody(body, null), null);
  assert.strictEqual(redactPromptFromBody(body, []), null);
  assert.strictEqual(redactPromptFromBody(body, [null]), null);
  assert.strictEqual(redactPromptFromBody(body, [{ offset: -1, len: 2 }]), null);
  assert.strictEqual(redactPromptFromBody(body, [{ offset: 0, len: 0 }]), null);
  assert.strictEqual(redactPromptFromBody(body, [{ offset: "x", len: 2 }]), null);
  assert.strictEqual(
    redactPromptFromBody(body, [{ offset: 0, len: 100000 }]),
    null,
    "span past the body length fails closed"
  );
});

test("redactPromptFromBody rejects overlapping spans (fail closed)", () => {
  const body = bodyFor("alpha bravo");
  const o = byteOffsetOf(body, "alpha bravo");
  const spans = [
    { offset: o, len: 5 }, // "alpha"
    { offset: o + 2, len: 5 }, // overlaps the first
  ];
  assert.strictEqual(redactPromptFromBody(body, spans), null);
});

// --- redactPromptFromBody: correctness (ASCII) ------------------------------

test("redactPromptFromBody replaces a single ASCII span", () => {
  const body = bodyFor("my secret key");
  const off = byteOffsetOf(body, "secret");
  const out = redactPromptFromBody(body, [{ offset: off, len: 6 }]);
  assert.strictEqual(out, "my " + REDACTION_PLACEHOLDER + " key");
});

test("redactPromptFromBody replaces multiple non-adjacent spans", () => {
  const body = bodyFor("aaa bbb ccc");
  const spans = [
    { offset: byteOffsetOf(body, "aaa"), len: 3 },
    { offset: byteOffsetOf(body, "ccc"), len: 3 },
  ];
  const out = redactPromptFromBody(body, spans);
  assert.strictEqual(out, `${REDACTION_PLACEHOLDER} bbb ${REDACTION_PLACEHOLDER}`);
});

// --- redactPromptFromBody: UTF-8 correctness (the C1 regression) ------------

test("redactPromptFromBody honors UTF-8 byte offsets after a multi-byte char", () => {
  // A 4-byte emoji precedes the secret. With the old string-index splice the
  // offsets would be wrong by (bytes - code units); the byte-domain fix keeps
  // them correct.
  const content = "😀 my secret here";
  const body = bodyFor(content);
  const off = byteOffsetOf(body, "secret");
  const out = redactPromptFromBody(body, [{ offset: off, len: 6 }]);
  assert.strictEqual(out, `😀 my ${REDACTION_PLACEHOLDER} here`);
});

test("redactPromptFromBody redacts a multi-byte secret cleanly", () => {
  const content = "name: 日本語秘密 end";
  const body = bodyFor(content);
  const off = byteOffsetOf(body, "日本語秘密");
  const len = Buffer.byteLength("日本語秘密", "utf8");
  const out = redactPromptFromBody(body, [{ offset: off, len }]);
  assert.strictEqual(out, `name: ${REDACTION_PLACEHOLDER} end`);
});

test("redactPromptFromBody fails closed on a span that splits a multi-byte char", () => {
  const body = bodyFor("😀x");
  const emojiStart = byteOffsetOf(body, "😀");
  // Cut one byte into the 4-byte emoji: the result is invalid UTF-8.
  const out = redactPromptFromBody(body, [{ offset: emojiStart + 1, len: 1 }]);
  assert.strictEqual(out, null);
});

test("redactPromptFromBody fails closed when the splice breaks JSON structure", () => {
  const body = bodyFor("hello");
  // Redact the closing brace region — decodes fine but is no longer valid JSON.
  const out = redactPromptFromBody(body, [{ offset: body.length - 2, len: 2 }]);
  assert.strictEqual(out, null);
});

// --- safeParseVerdict --------------------------------------------------------

test("safeParseVerdict fails closed on unreadable / malformed / unknown", async () => {
  assert.strictEqual(
    (await safeParseVerdict(fakeResponse(200, null, { throwOnJson: true }))).action,
    "block"
  );
  assert.strictEqual((await safeParseVerdict(fakeResponse(200, {}))).action, "block");
  assert.strictEqual(
    (await safeParseVerdict(fakeResponse(200, { action: "sideways" }))).action,
    "block"
  );
});

test("safeParseVerdict accepts a valid verdict and coerces optional fields", async () => {
  const v = await safeParseVerdict(
    fakeResponse(200, { action: "warn", reason: 5, notice: null, redactions: "no" })
  );
  assert.strictEqual(v.action, "warn");
  assert.strictEqual(v.reason, "");
  assert.strictEqual(v.notice, "");
  assert.deepStrictEqual(v.redactions, []);
});

// --- checkPrompt -------------------------------------------------------------

test("checkPrompt allows an empty prompt without any network call", async () => {
  let called = false;
  await withFetch(
    async () => {
      called = true;
      return fakeResponse(200, { action: "allow" });
    },
    async () => {
      const v = await checkPrompt("", "chatgpt.com");
      assert.strictEqual(v.action, "allow");
      assert.strictEqual(called, false);
      assert.strictEqual((await checkPrompt(42, "x")).action, "allow");
    }
  );
});

test("checkPrompt sends the right headers and returns an allow verdict", async () => {
  let seen = null;
  await withFetch(
    async (url, opts) => {
      seen = { url, opts };
      return fakeResponse(200, { action: "allow" });
    },
    async () => {
      const v = await checkPrompt("hi", "chatgpt.com");
      assert.strictEqual(v.action, "allow");
      assert.strictEqual(seen.opts.method, "POST");
      assert.strictEqual(seen.opts.headers["X-PromptFence-Source"], "browser");
      assert.strictEqual(seen.opts.headers["X-PromptFence-Target"], "openai");
      assert.strictEqual(seen.opts.headers["X-PromptFence-Host"], "chatgpt.com");
    }
  );
});

test("checkPrompt omits the target header for an unknown host", async () => {
  let seen = null;
  await withFetch(
    async (url, opts) => {
      seen = opts;
      return fakeResponse(200, { action: "allow" });
    },
    async () => {
      await checkPrompt("hi", "example.com");
      assert.ok(!("X-PromptFence-Target" in seen.headers));
      assert.strictEqual(seen.headers["X-PromptFence-Host"], "example.com");
    }
  );
});

test("checkPrompt fails closed when the service is unreachable", async () => {
  await withFetch(
    async () => {
      throw new Error("ECONNREFUSED");
    },
    async () => {
      const v = await checkPrompt("hi", "chatgpt.com");
      assert.strictEqual(v.action, "block");
      assert.match(v.reason, /unreachable/);
    }
  );
});

test("checkPrompt returns the block verdict on a 403", async () => {
  await withFetch(
    async () => fakeResponse(403, { action: "block", reason: "policy" }),
    async () => {
      const v = await checkPrompt("hi", "chatgpt.com");
      assert.strictEqual(v.action, "block");
      assert.strictEqual(v.reason, "policy");
    }
  );
});

test("checkPrompt fails closed on a 403 whose body is not a block", async () => {
  await withFetch(
    async () => fakeResponse(403, { action: "allow" }),
    async () => {
      const v = await checkPrompt("hi", "chatgpt.com");
      assert.strictEqual(v.action, "block");
      assert.match(v.reason, /Blocked by policy/);
    }
  );
});

test("checkPrompt fails closed on any other non-200 status", async () => {
  await withFetch(
    async () => fakeResponse(500, null),
    async () => {
      const v = await checkPrompt("hi", "chatgpt.com");
      assert.strictEqual(v.action, "block");
      assert.match(v.reason, /HTTP 500/);
    }
  );
});

test("checkPrompt attaches redactedText on a valid redact verdict", async () => {
  const prompt = "my secret key";
  const body = bodyFor(prompt);
  const off = byteOffsetOf(body, "secret");
  await withFetch(
    async () =>
      fakeResponse(200, {
        action: "redact",
        redactions: [{ offset: off, len: 6 }],
      }),
    async () => {
      const v = await checkPrompt(prompt, "chatgpt.com");
      assert.strictEqual(v.action, "redact");
      assert.strictEqual(v.redactedText, `my ${REDACTION_PLACEHOLDER} key`);
    }
  );
});

test("checkPrompt fails closed when a redact verdict's spans cannot be applied", async () => {
  await withFetch(
    async () =>
      fakeResponse(200, { action: "redact", redactions: [{ offset: 99999, len: 4 }] }),
    async () => {
      const v = await checkPrompt("short", "chatgpt.com");
      assert.strictEqual(v.action, "block");
      assert.match(v.reason, /could not apply redaction/);
    }
  );
});

// --- onPfCheck (listener body) ----------------------------------------------

test("onPfCheck ignores non-pf-check messages", () => {
  assert.strictEqual(onPfCheck(null, {}, () => {}), false);
  assert.strictEqual(onPfCheck({ type: "other" }, {}, () => {}), false);
});

test("onPfCheck runs a check and responds asynchronously (true)", async () => {
  const responded = new Promise((resolve) => {
    const ret = onPfCheck({ type: "pf-check", text: "", host: "x" }, {}, resolve);
    assert.strictEqual(ret, true, "keeps the response channel open");
  });
  const verdict = await responded;
  assert.strictEqual(verdict.action, "allow");
});

test("onPfCheck fails closed if the check chain throws", async () => {
  // Force checkPrompt's fetch to throw synchronously inside the promise chain by
  // making global.fetch itself throw; the .catch path yields a block.
  await withFetch(
    () => {
      throw new Error("boom");
    },
    () =>
      new Promise((resolve) => {
        onPfCheck({ type: "pf-check", text: "hi", host: "chatgpt.com" }, {}, (v) => {
          assert.strictEqual(v.action, "block");
          resolve();
        });
      })
  );
});
