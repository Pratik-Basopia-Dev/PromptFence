"use strict";

// Unit tests for the isolated-world relay + banner (content.js). Run with:
//   node --test
//   node --test --experimental-test-coverage
//
// content.js references the browser globals at call time and installs its
// listener only when window + chrome exist. We build minimal fakes for those
// globals, then exercise the exported functions directly.

const test = require("node:test");
const assert = require("node:assert");

// Minimal fake DOM element: records style/attrs and remove().
function makeElement() {
  return {
    style: {},
    attrs: {},
    title: "",
    textContent: "",
    _clickHandler: null,
    removed: false,
    setAttribute(k, v) {
      this.attrs[k] = v;
    },
    addEventListener(type, fn) {
      if (type === "click") this._clickHandler = fn;
    },
    remove() {
      this.removed = true;
    },
  };
}

// installEnv sets up global window/document/location/chrome fakes and returns
// handles the tests inspect. Timers are stubbed to run synchronously so the
// warn auto-dismiss path is covered without waiting.
function installEnv() {
  const posted = [];
  const appended = [];
  const win = {
    __promptFenceRelayInstalled: false,
    _msgHandler: null,
    addEventListener(type, fn) {
      if (type === "message") this._msgHandler = fn;
    },
    postMessage(msg, origin) {
      posted.push({ msg, origin });
    },
  };
  const documentElement = {
    appendChild(el) {
      appended.push(el);
    },
  };
  const doc = {
    created: [],
    createElement(tag) {
      const el = makeElement();
      el.tag = tag;
      this.created.push(el);
      return el;
    },
    documentElement,
  };
  const chrome = {
    runtime: {
      lastError: null,
      _reply: undefined,
      _throw: false,
      sendMessage(msg, cb) {
        this._sent = msg;
        if (this._throw) throw new Error("no receiver");
        cb(this._reply);
      },
    },
  };
  const timers = [];
  global.window = win;
  global.document = doc;
  global.location = { origin: "https://example.test" };
  global.chrome = chrome;
  global.setTimeout = (fn) => {
    timers.push(fn);
    fn(); // run immediately so the auto-dismiss branch executes
    return 0;
  };
  return { win, doc, chrome, posted, appended, timers };
}

// Load the module once; its functions read the globals lazily at call time.
let mod;
test.before(() => {
  installEnv();
  mod = require("./content.js");
});

test.beforeEach(() => {
  installEnv();
  mod.resetBanner();
});

// --- failClosed --------------------------------------------------------------

test("failClosed blocks", () => {
  assert.strictEqual(mod.failClosed().action, "block");
});

// --- install -----------------------------------------------------------------

test("install wires the message listener exactly once", () => {
  const env = installEnv();
  mod.install();
  assert.strictEqual(env.win.__promptFenceRelayInstalled, true);
  assert.strictEqual(typeof env.win._msgHandler, "function");
  // Second call is a no-op (does not replace the handler).
  const first = env.win._msgHandler;
  env.win._msgHandler = null;
  mod.install();
  assert.strictEqual(env.win._msgHandler, null, "second install did nothing");
  assert.strictEqual(first === mod.handleMessage, true);
});

// --- handleMessage -----------------------------------------------------------

test("handleMessage ignores foreign sources and non-req data", () => {
  const env = installEnv();
  mod.handleMessage({ source: {}, data: { __pfDir: "req" } }); // not our window
  mod.handleMessage({ source: env.win, data: null });
  mod.handleMessage({ source: env.win, data: { __pfDir: "res" } });
  assert.strictEqual(env.posted.length, 0);
  assert.strictEqual(env.chrome.runtime._sent, undefined);
});

test("handleMessage relays a verdict back to the page and announces it", () => {
  const env = installEnv();
  env.chrome.runtime._reply = { action: "warn", notice: "heads up" };
  mod.handleMessage({
    source: env.win,
    data: { __pfDir: "req", id: "pf-1", text: "hi", host: "chatgpt.com" },
  });
  assert.deepStrictEqual(env.chrome.runtime._sent, {
    type: "pf-check",
    text: "hi",
    host: "chatgpt.com",
  });
  assert.strictEqual(env.posted.length, 1);
  assert.strictEqual(env.posted[0].msg.__pfDir, "res");
  assert.strictEqual(env.posted[0].msg.id, "pf-1");
  assert.strictEqual(env.posted[0].msg.verdict.action, "warn");
  assert.strictEqual(env.posted[0].origin, "https://example.test");
  // warn => a banner was created.
  assert.strictEqual(env.appended.length, 1);
});

test("handleMessage fails closed when the runtime reports lastError", () => {
  const env = installEnv();
  env.chrome.runtime.lastError = { message: "gone" };
  env.chrome.runtime._reply = undefined;
  mod.handleMessage({
    source: env.win,
    data: { __pfDir: "req", id: "x", text: "hi", host: "h" },
  });
  assert.strictEqual(env.posted[0].msg.verdict.action, "block");
});

test("handleMessage fails closed when sendMessage throws", () => {
  const env = installEnv();
  env.chrome.runtime._throw = true;
  mod.handleMessage({
    source: env.win,
    data: { __pfDir: "req", id: "x", text: "hi", host: "h" },
  });
  assert.strictEqual(env.posted[0].msg.verdict.action, "block");
});

// --- announce ----------------------------------------------------------------

test("announce is silent for allow and null verdicts", () => {
  const env = installEnv();
  mod.resetBanner();
  mod.announce(null);
  mod.announce({ action: "allow" });
  assert.strictEqual(env.appended.length, 0);
});

test("announce shows a banner for warn, redact, and block", () => {
  for (const action of ["warn", "redact", "block"]) {
    const env = installEnv();
    mod.resetBanner();
    mod.announce({ action, reason: "r" });
    assert.strictEqual(env.appended.length, 1, `${action} should show a banner`);
    assert.match(env.appended[0].textContent, /PromptFence:/);
  }
});

test("announce redact banner mentions the redaction", () => {
  const env = installEnv();
  mod.resetBanner();
  mod.announce({ action: "redact", notice: "found a key" });
  assert.match(env.appended[0].textContent, /\[REDACTED\]/);
});

test("announce falls back to default copy when no notice/reason is present", () => {
  const cases = [
    ["warn", /Proceed with caution/],
    ["redact", /Sensitive data redacted/],
    ["block", /Blocked by PromptFence policy/],
  ];
  for (const [action, re] of cases) {
    const env = installEnv();
    mod.resetBanner();
    mod.announce({ action });
    assert.match(env.appended[0].textContent, re, `${action} default copy`);
  }
});

test("handleMessage fails closed when the runtime returns a falsy verdict", () => {
  const env = installEnv();
  env.chrome.runtime.lastError = null;
  env.chrome.runtime._reply = undefined; // no verdict, no error
  mod.handleMessage({
    source: env.win,
    data: { __pfDir: "req", id: "x", text: "hi", host: "h" },
  });
  assert.strictEqual(env.posted[0].msg.verdict.action, "block");
});

// --- showBanner --------------------------------------------------------------

test("showBanner creates, styles, and attaches the banner once", () => {
  const env = installEnv();
  mod.resetBanner();
  mod.showBanner("block", "denied");
  assert.strictEqual(env.doc.created.length, 1);
  const el = env.doc.created[0];
  assert.strictEqual(el.attrs["data-promptfence"], "banner");
  assert.strictEqual(el.style.background, "#7a1c1c");
  assert.strictEqual(el.textContent, "PromptFence: denied");
  // A second call reuses the same element (no new createElement).
  mod.showBanner("warn", "careful");
  assert.strictEqual(env.doc.created.length, 1);
  assert.strictEqual(el.style.background, "#7a5b00");
});

test("showBanner uses the block palette for an unknown kind", () => {
  const env = installEnv();
  mod.resetBanner();
  mod.showBanner("mystery", "hmm");
  assert.strictEqual(env.doc.created[0].style.background, "#7a1c1c");
});

test("showBanner click handler and warn auto-dismiss remove the element", () => {
  const env = installEnv();
  mod.resetBanner();
  mod.showBanner("warn", "careful"); // setTimeout stub runs the dismiss now
  const el = env.doc.created[0];
  assert.strictEqual(el.removed, true, "warn auto-dismiss removed the banner");
  // The click handler also removes.
  el.removed = false;
  el._clickHandler();
  assert.strictEqual(el.removed, true);
});

// --- Diagnostics -------------------------------------------------------------

// This bridge fails closed on two distinct causes that look identical from the
// page: the worker did not answer, and the extension context was invalidated
// (reloaded/updated while the page stayed open). Only the second is fixed by
// reloading the page, so the records must tell them apart.

const NL = String.fromCharCode(10);

// withLog captures console.info for the duration of fn with the flag forced on
// or off, then restores both the console and the flag.
function withLog(on, fn) {
  const records = [];
  const orig = console.info;
  console.info = (msg, fields) => records.push({ msg, fields });
  mod.setDebug(on);
  try {
    fn(records);
  } finally {
    console.info = orig;
    mod.setDebug(false);
  }
  return records;
}

function recordFor(records, re) {
  return records.find((r) => re.test(String(r.msg)));
}

// reqFor builds a page-world request message carrying prompt text.
function reqFor(env, text) {
  return {
    source: env.win,
    data: { __pfDir: "req", id: "pf-1", text, host: "chatgpt.com" },
  };
}

test("no diagnostics are emitted while the flag is off", () => {
  const env = installEnv();
  const records = withLog(false, () => {
    env.chrome.runtime._reply = undefined; // worker answered with nothing
    mod.handleMessage(reqFor(env, "hello"));
  });
  assert.deepStrictEqual(records, [], "the flag actually gates output");
  // The verdict still goes back to the page regardless of logging.
  assert.strictEqual(env.posted.length, 1);
  assert.strictEqual(env.posted[0].msg.verdict.action, "block");
});

test("an empty verdict from the worker is named as such", () => {
  const env = installEnv();
  const records = withLog(true, () => {
    env.chrome.runtime._reply = undefined;
    mod.handleMessage(reqFor(env, "hello"));
  });
  const rec = recordFor(records, /service worker did not answer/);
  assert.ok(rec, "the cause of the fail-closed block is stated");
  assert.strictEqual(rec.fields.host, "chatgpt.com");
  assert.strictEqual(rec.fields.last_error, "empty verdict");
});

test("a chrome.runtime.lastError is carried into the record", () => {
  const env = installEnv();
  const records = withLog(true, () => {
    env.chrome.runtime.lastError = { message: "Could not establish connection" };
    env.chrome.runtime._reply = undefined;
    mod.handleMessage(reqFor(env, "hello"));
  });
  const rec = recordFor(records, /service worker did not answer/);
  assert.ok(rec);
  assert.match(rec.fields.last_error, /Could not establish connection/);
});

test("a throwing sendMessage is reported as an invalidated context", () => {
  const env = installEnv();
  const records = withLog(true, () => {
    env.chrome.runtime._throw = true;
    mod.handleMessage(reqFor(env, "hello"));
  });
  const rec = recordFor(records, /cannot reach the extension/);
  assert.ok(rec, "distinguished from a worker that simply did not answer");
  assert.strictEqual(rec.fields.host, "chatgpt.com");
  assert.strictEqual(typeof rec.fields.error_name, "string");
  // The page still fails closed.
  assert.strictEqual(env.posted[0].msg.verdict.action, "block");
});

test("a successful relay logs nothing (the worker owns the audit record)", () => {
  const env = installEnv();
  const records = withLog(true, () => {
    env.chrome.runtime._reply = { action: "allow" };
    mod.handleMessage(reqFor(env, "hello"));
  });
  assert.deepStrictEqual(
    records,
    [],
    "no record here: it would duplicate the worker's verdict record on every prompt"
  );
});

// --- DLP canary --------------------------------------------------------------

test("no bridge diagnostic contains the prompt text", () => {
  const CANARY = "AKIAIOSFODNN7EXAMPLE-canary";
  const prompt = "please review " + CANARY;

  for (const setup of [
    (env) => {
      env.chrome.runtime._reply = undefined;
    },
    (env) => {
      env.chrome.runtime.lastError = { message: "boom" };
      env.chrome.runtime._reply = undefined;
    },
    (env) => {
      env.chrome.runtime._throw = true;
    },
  ]) {
    const env = installEnv();
    const records = withLog(true, () => {
      setup(env);
      mod.handleMessage(reqFor(env, prompt));
    });
    assert.ok(records.length > 0, "the branch under test emitted a record");
    const dump = JSON.stringify(records);
    assert.ok(!dump.includes(CANARY), "prompt text leaked: " + dump);
    assert.ok(!dump.includes("please review"), "prompt prefix leaked: " + dump);
  }
});

// --- watchDebugFlag ----------------------------------------------------------

// installStorage gives the fake chrome a storage slice returning `initial`, and
// hands back a fire() for driving onChanged.
function installStorage(env, initial) {
  const listeners = [];
  env.chrome.storage = {
    local: {
      get(keys, cb) {
        cb(initial);
      },
    },
    onChanged: {
      addListener(fn) {
        listeners.push(fn);
      },
    },
  };
  return (changes, area) => {
    for (const fn of listeners) fn(changes, area);
  };
}

// captureFailure drives one fail-closed relay and returns what was logged,
// without touching the debug flag (so the flag's own source is under test).
function captureFailure(env) {
  const records = [];
  const orig = console.info;
  console.info = (msg, fields) => records.push({ msg, fields });
  try {
    env.chrome.runtime._reply = undefined;
    mod.handleMessage(reqFor(env, "hello"));
  } finally {
    console.info = orig;
  }
  return records;
}

test("watchDebugFlag turns diagnostics on from storage at startup", () => {
  const env = installEnv();
  installStorage(env, { pfDebug: true });
  mod.setDebug(false);
  mod.watchDebugFlag();
  try {
    assert.ok(
      recordFor(captureFailure(env), /service worker did not answer/),
      "the stored flag enabled logging"
    );
  } finally {
    mod.setDebug(false);
  }
});

test("watchDebugFlag leaves diagnostics off unless pfDebug is strictly true", () => {
  for (const stored of [{}, { pfDebug: false }, { pfDebug: "true" }, { pfDebug: 1 }]) {
    const env = installEnv();
    installStorage(env, stored);
    mod.setDebug(false);
    mod.watchDebugFlag();
    try {
      assert.deepStrictEqual(
        captureFailure(env),
        [],
        "a truthy-but-not-true value must not enable logging: " + JSON.stringify(stored)
      );
    } finally {
      mod.setDebug(false);
    }
  }
});

test("watchDebugFlag follows a later change without reloading the page", () => {
  // The load-bearing half: this content script is injected at document_start, so
  // without following changes a flag flipped mid-incident would not take effect
  // until the user reloaded every open tab.
  const env = installEnv();
  const fire = installStorage(env, {});
  mod.setDebug(false);
  mod.watchDebugFlag();
  try {
    assert.deepStrictEqual(captureFailure(env), [], "off to begin with");

    fire({ pfDebug: { newValue: true } }, "local");
    assert.ok(recordFor(captureFailure(env), /did not answer/), "turned on");

    fire({ pfDebug: { newValue: false } }, "local");
    assert.deepStrictEqual(captureFailure(env), [], "turned back off");

    // Unrelated keys and other storage areas are ignored.
    fire({ pfDebug: { newValue: true } }, "sync");
    assert.deepStrictEqual(captureFailure(env), [], "a different area is ignored");
    fire({ other: { newValue: true } }, "local");
    assert.deepStrictEqual(captureFailure(env), [], "an unrelated key is ignored");
  } finally {
    mod.setDebug(false);
  }
});

test("watchDebugFlag is inert and never throws without chrome.storage", () => {
  const env = installEnv();
  delete env.chrome.storage; // the default fake has none
  assert.doesNotThrow(() => mod.watchDebugFlag());
  env.chrome.storage = {};
  assert.doesNotThrow(() => mod.watchDebugFlag());
  env.chrome.storage = {
    local: {
      get() {
        throw new Error("storage unavailable");
      },
    },
  };
  assert.doesNotThrow(() => mod.watchDebugFlag());
  // Relaying still works with diagnostics unavailable.
  env.chrome.runtime._reply = { action: "allow" };
  mod.handleMessage(reqFor(env, "hello"));
  assert.strictEqual(env.posted[0].msg.verdict.action, "allow");
});

test("a control character in a worker error cannot forge a second record", () => {
  const env = installEnv();
  const records = withLog(true, () => {
    env.chrome.runtime.lastError = {
      message: "boom" + NL + "[PromptFence] verdict allow",
    };
    env.chrome.runtime._reply = undefined;
    mod.handleMessage(reqFor(env, "hello"));
  });
  const rec = recordFor(records, /service worker did not answer/);
  assert.ok(rec);
  // console.info takes the fields as a structured object, so a newline inside a
  // value cannot split the record the way it would in a line-oriented log. This
  // pins that the value is passed as a field and not concatenated into the
  // message, which is what makes that true.
  assert.strictEqual(typeof rec.fields.last_error, "string");
  assert.ok(!String(rec.msg).includes(NL), "the message line stays intact");
});
