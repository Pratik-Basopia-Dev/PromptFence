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
  INGEST_URL,
  REDACTION_PLACEHOLDER,
  DEBUG_KEY,
  MAX_LOG_VALUE_LEN,
  failClosed,
  targetForHost,
  checkPrompt,
  redactPromptFromBody,
  safeParseVerdict,
  onPfCheck,
  setDebug,
  isDebug,
  sanitizeForLog,
  watchDebugFlag,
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

// --- Diagnostics -------------------------------------------------------------

// Control characters are built with String.fromCharCode rather than typed as
// escapes, so no literal control byte can end up in this source file.
const NL = String.fromCharCode(10);
const TAB = String.fromCharCode(9);
const NUL = String.fromCharCode(0);
const DEL = String.fromCharCode(127);

// withLog captures console.info records for the duration of fn, with the debug
// flag forced on (or off). Returns the captured records: each is
// { msg, fields } as the log() helper emits them.
async function withLog(on, fn) {
  const records = [];
  const origInfo = console.info;
  const origError = console.error;
  console.info = (msg, fields) => records.push({ msg, fields });
  console.error = (msg, fields) => records.push({ msg, fields, level: "error" });
  setDebug(on);
  try {
    await fn(records);
  } finally {
    console.info = origInfo;
    console.error = origError;
    setDebug(false);
  }
  return records;
}

// hasRecord reports whether any captured record's message matches `re`.
function hasRecord(records, re) {
  return records.some((r) => re.test(String(r.msg)));
}

// recordFor returns the first record matching `re`, or undefined.
function recordFor(records, re) {
  return records.find((r) => re.test(String(r.msg)));
}

test("setDebug/isDebug toggle the flag and default to off", () => {
  assert.strictEqual(isDebug(), false, "diagnostics are off by default");
  setDebug(true);
  assert.strictEqual(isDebug(), true);
  // Only a strict true enables it, so a stray truthy storage value cannot.
  setDebug("yes");
  assert.strictEqual(isDebug(), false);
  setDebug(false);
});

test("no diagnostics are emitted while the flag is off", async () => {
  const records = await withLog(false, async () => {
    await withFetch(async () => {
      throw new Error("refused");
    }, async () => {
      const v = await checkPrompt("hello", "chatgpt.com");
      assert.strictEqual(v.action, "block", "still fails closed");
    });
  });
  assert.deepStrictEqual(records, [], "the flag actually gates output");
});

// --- sanitizeForLog ----------------------------------------------------------

test("sanitizeForLog strips control characters and caps length", () => {
  assert.strictEqual(sanitizeForLog("a" + TAB + "b" + NUL + "c" + DEL + "d"), "abcd");
  const forged = "reason" + NL + "[PromptFence] verdict allow";
  assert.ok(!sanitizeForLog(forged).includes(NL));
  assert.strictEqual(
    sanitizeForLog("x".repeat(MAX_LOG_VALUE_LEN * 4)).length,
    MAX_LOG_VALUE_LEN
  );
  assert.strictEqual(sanitizeForLog("ordinary reason"), "ordinary reason");
});

test("sanitizeForLog yields an empty string for non-strings", () => {
  for (const v of [undefined, null, 7, {}, [], true]) {
    assert.strictEqual(sanitizeForLog(v), "");
  }
});

// --- the failure paths are distinguishable -----------------------------------

// Every path below reaches the user as the same fail-closed block, so the record
// is the only thing that tells them apart. That is the whole point of these
// diagnostics: the fix for "the service is not running" is not the fix for "the
// service is wedged" or for "browser capture is disabled in promptfence.yaml".

test("a refused connection is logged as unreachable, not as a timeout", async () => {
  const records = await withLog(true, async () => {
    await withFetch(async () => {
      const e = new Error("Failed to fetch");
      e.name = "TypeError";
      throw e;
    }, () => checkPrompt("hello", "chatgpt.com"));
  });
  const rec = recordFor(records, /unreachable/);
  assert.ok(rec, "the unreachable record was emitted");
  assert.strictEqual(rec.fields.timed_out, false, "a refusal is not a timeout");
  assert.strictEqual(rec.fields.error_name, "TypeError");
  assert.strictEqual(typeof rec.fields.took_ms, "number");
  assert.strictEqual(rec.fields.url, INGEST_URL);
});

test("a timeout is logged as timed_out so it is not read as a refusal", async () => {
  const records = await withLog(true, async () => {
    await withFetch(async () => {
      const e = new Error("aborted");
      e.name = "AbortError";
      throw e;
    }, () => checkPrompt("hello", "chatgpt.com"));
  });
  const rec = recordFor(records, /unreachable/);
  assert.ok(rec);
  assert.strictEqual(rec.fields.timed_out, true);
  assert.strictEqual(rec.fields.error_name, "AbortError");
  assert.strictEqual(typeof rec.fields.timeout_ms, "number");
});

test("a 403 is logged as a refused surface, not as a fault", async () => {
  const records = await withLog(true, async () => {
    await withFetch(
      async () => fakeResponse(403, { action: "block", reason: "surface disabled" }),
      () => checkPrompt("hello", "chatgpt.com")
    );
  });
  assert.ok(hasRecord(records, /refused this surface \(403\)/));
});

test("an unexpected status is logged with the status code", async () => {
  const records = await withLog(true, async () => {
    await withFetch(async () => fakeResponse(500, {}), () =>
      checkPrompt("hello", "chatgpt.com")
    );
  });
  const rec = recordFor(records, /unexpected status/);
  assert.ok(rec);
  assert.strictEqual(rec.fields.status, 500);
});

test("an unreadable verdict body is logged by error name only", async () => {
  const records = await withLog(true, async () => {
    await withFetch(
      async () => fakeResponse(200, null, { throwOnJson: true }),
      () => checkPrompt("hello", "chatgpt.com")
    );
  });
  const rec = recordFor(records, /verdict body unreadable/);
  assert.ok(rec);
  assert.strictEqual(typeof rec.fields.error_name, "string");
  // A parse error can quote the input it choked on, which would be the prompt.
  assert.ok(
    !("error" in rec.fields) && !("message" in rec.fields),
    "the parse error's message is never logged"
  );
});

test("a malformed verdict and an unknown action are logged distinctly", async () => {
  const malformed = await withLog(true, async () => {
    await withFetch(async () => fakeResponse(200, { nope: 1 }), () =>
      checkPrompt("hello", "chatgpt.com")
    );
  });
  assert.ok(hasRecord(malformed, /malformed/));

  const unknown = await withLog(true, async () => {
    await withFetch(async () => fakeResponse(200, { action: "detonate" }), () =>
      checkPrompt("hello", "chatgpt.com")
    );
  });
  const rec = recordFor(unknown, /unknown action/);
  assert.ok(rec, "version skew with checksvc is named");
  assert.strictEqual(rec.fields.action, "detonate");
});

test("an unknown action carrying control characters is sanitized in the record", async () => {
  const records = await withLog(true, async () => {
    await withFetch(
      async () => fakeResponse(200, { action: "x" + NL + "[PromptFence] verdict" }),
      () => checkPrompt("hello", "chatgpt.com")
    );
  });
  const rec = recordFor(records, /unknown action/);
  assert.ok(rec);
  assert.ok(!rec.fields.action.includes(NL), "cannot forge a second record");
});

test("an inapplicable redact verdict logs the span count, never the spans", async () => {
  const records = await withLog(true, async () => {
    await withFetch(
      async () =>
        fakeResponse(200, {
          action: "redact",
          redactions: [{ offset: 99999, len: 4 }],
        }),
      () => checkPrompt("my secret", "chatgpt.com")
    );
  });
  const rec = recordFor(records, /redaction could not be applied/);
  assert.ok(rec);
  assert.strictEqual(rec.fields.spans, 1);
  // Offsets index prompt bytes, so they locate the secret and must not be logged.
  assert.ok(!("redactions" in rec.fields));
  assert.ok(!JSON.stringify(rec.fields).includes("99999"));
});

// --- the audit record --------------------------------------------------------

test("a successful check logs the action and the prompt LENGTH, never the text", async () => {
  const prompt = "my aws key is AKIAIOSFODNN7EXAMPLE";
  const records = await withLog(true, async () => {
    await withFetch(
      async () => fakeResponse(200, { action: "allow", reason: "clean" }),
      () => checkPrompt(prompt, "chatgpt.com")
    );
  });
  const rec = recordFor(records, /^\[PromptFence\] verdict$/);
  assert.ok(rec, "the audit record was emitted");
  assert.strictEqual(rec.fields.action, "allow");
  assert.strictEqual(rec.fields.text_len, prompt.length);
  assert.strictEqual(rec.fields.host, "chatgpt.com");
  assert.strictEqual(typeof rec.fields.took_ms, "number");
});

test("a verdict reason from the server is sanitized before it is logged", async () => {
  const records = await withLog(true, async () => {
    await withFetch(
      async () =>
        fakeResponse(200, {
          action: "warn",
          reason: "careful" + NL + "[PromptFence] verdict",
        }),
      () => checkPrompt("hello", "chatgpt.com")
    );
  });
  const rec = recordFor(records, /^\[PromptFence\] verdict$/);
  assert.ok(rec);
  assert.ok(!rec.fields.reason.includes(NL));
});

// --- DLP canary --------------------------------------------------------------

// The project invariant: nothing derived from the prompt text reaches a log, at
// any level, on any path. This drives every branch above with a recognizable
// secret in the prompt and greps the whole captured output for it.
//
// Note what this does NOT claim: a server-supplied field (an unknown action, a
// reason) is echoed into its record by design — that is how version skew and
// policy decisions stay diagnosable — so the fakes below keep the canary out of
// the responses. The prompt is the thing under test.
test("no diagnostic on any path contains the prompt text", async () => {
  const CANARY = "AKIAIOSFODNN7EXAMPLE-canary";
  const prompt = "please review " + CANARY + " for me";

  const responders = [
    () => {
      const e = new Error("connection refused");
      e.name = "TypeError";
      throw e;
    },
    () => {
      const e = new Error("aborted");
      e.name = "AbortError";
      throw e;
    },
    async () => fakeResponse(403, { action: "block", reason: "surface disabled" }),
    async () => fakeResponse(500, {}),
    async () => fakeResponse(200, null, { throwOnJson: true }),
    async () => fakeResponse(200, { nope: 1 }),
    async () => fakeResponse(200, { action: "detonate" }),
    async () => fakeResponse(200, { action: "allow", reason: "clean" }),
    async () => fakeResponse(200, { action: "warn", reason: "looks risky" }),
    async () =>
      fakeResponse(200, { action: "redact", redactions: [{ offset: 99999, len: 4 }] }),
  ];

  for (const impl of responders) {
    const records = await withLog(true, async () => {
      await withFetch(impl, () => checkPrompt(prompt, "chatgpt.com"));
    });
    assert.ok(records.length > 0, "the branch under test emitted a record");
    const dump = JSON.stringify(records);
    assert.ok(
      !dump.includes(CANARY),
      "prompt text leaked into a diagnostic: " + dump
    );
    // The prompt's length is fine and is the point; the text is not.
    assert.ok(!dump.includes("please review"), "prompt prefix leaked: " + dump);
  }
});

test("a successful redaction never logs the redacted text either", async () => {
  const CANARY = "AKIAIOSFODNN7EXAMPLE-canary";
  const prompt = "key " + CANARY + " here";
  const body = bodyFor(prompt);
  const off = byteOffsetOf(body, CANARY);
  const records = await withLog(true, async () => {
    await withFetch(
      async () =>
        fakeResponse(200, {
          action: "redact",
          reason: "credential",
          redactions: [{ offset: off, len: Buffer.byteLength(CANARY, "utf8") }],
        }),
      async () => {
        const v = await checkPrompt(prompt, "chatgpt.com");
        assert.strictEqual(v.action, "redact");
        assert.ok(v.redactedText.includes(REDACTION_PLACEHOLDER), "sanity: applied");
      }
    );
  });
  const dump = JSON.stringify(records);
  assert.ok(!dump.includes(CANARY), "the secret leaked: " + dump);
  assert.ok(!dump.includes("redactedText"), "the rewritten prompt is not logged");
});

// --- watchDebugFlag ----------------------------------------------------------

// makeStorage fakes the slice of chrome.storage this worker uses.
function makeStorage(initial, opts) {
  const listeners = [];
  return {
    listeners,
    local: {
      get(keys, cb) {
        if (opts && opts.throwOnGet) throw new Error("storage unavailable");
        cb(initial);
      },
    },
    onChanged: {
      addListener(fn) {
        listeners.push(fn);
      },
    },
    fire(changes, area) {
      for (const fn of listeners) fn(changes, area);
    },
  };
}

test("watchDebugFlag reads the flag at startup", () => {
  setDebug(false);
  watchDebugFlag(makeStorage({ [DEBUG_KEY]: true }));
  assert.strictEqual(isDebug(), true);

  watchDebugFlag(makeStorage({ [DEBUG_KEY]: false }));
  assert.strictEqual(isDebug(), false);

  // Only a strict true counts, so a leftover string value cannot enable logging.
  watchDebugFlag(makeStorage({ [DEBUG_KEY]: "true" }));
  assert.strictEqual(isDebug(), false);
});

test("watchDebugFlag follows a later change without a worker restart", () => {
  // This is the load-bearing half: a service worker cannot be restarted on
  // demand mid-incident, so a flag that only read at startup would not take
  // effect until the next unload.
  setDebug(false);
  const storage = makeStorage({});
  watchDebugFlag(storage);
  assert.strictEqual(isDebug(), false);

  storage.fire({ [DEBUG_KEY]: { newValue: true } }, "local");
  assert.strictEqual(isDebug(), true);

  storage.fire({ [DEBUG_KEY]: { newValue: false } }, "local");
  assert.strictEqual(isDebug(), false);
});

test("watchDebugFlag ignores changes to other keys and other areas", () => {
  setDebug(false);
  const storage = makeStorage({});
  watchDebugFlag(storage);

  storage.fire({ somethingElse: { newValue: true } }, "local");
  assert.strictEqual(isDebug(), false, "an unrelated key is ignored");

  storage.fire({ [DEBUG_KEY]: { newValue: true } }, "sync");
  assert.strictEqual(isDebug(), false, "a different storage area is ignored");
});

test("watchDebugFlag never throws when storage is absent or broken", () => {
  setDebug(false);
  // Absent, partial, and throwing storage all leave checking unaffected.
  assert.doesNotThrow(() => watchDebugFlag(undefined));
  assert.doesNotThrow(() => watchDebugFlag({}));
  assert.doesNotThrow(() => watchDebugFlag({ local: {} }));
  assert.doesNotThrow(() => watchDebugFlag(makeStorage({}, { throwOnGet: true })));
  assert.strictEqual(isDebug(), false);
});

// --- onPfCheck's unexpected-throw path --------------------------------------

test("onPfCheck reports an unexpected throw even with diagnostics off", async () => {
  // checkPrompt is written never to throw, so reaching the catch indicates a bug
  // in this worker rather than an environment problem. The user cannot be asked
  // to reproduce a bug with a flag on, so this one record is unconditional and
  // at error level. Trigger: a fetch that resolves something that is not a
  // Response, so reading resp.status throws past checkPrompt's own try/catch.
  const records = await withLog(false, async () => {
    await withFetch(
      async () => undefined,
      () =>
        new Promise((resolve) => {
          const ret = onPfCheck(
            { type: "pf-check", text: "hi", host: "chatgpt.com" },
            {},
            (v) => {
              assert.strictEqual(v.action, "block", "still fails closed");
              assert.match(v.reason, /internal error/);
              resolve();
            }
          );
          assert.strictEqual(ret, true);
        })
    );
  });
  const rec = recordFor(records, /check threw unexpectedly/);
  assert.ok(rec, "the bug is reported regardless of the debug flag");
  assert.strictEqual(rec.level, "error", "at error level");
  assert.strictEqual(typeof rec.fields.error_name, "string");
});
