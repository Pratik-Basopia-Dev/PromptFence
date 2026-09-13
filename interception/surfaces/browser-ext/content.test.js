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
