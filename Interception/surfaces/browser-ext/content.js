/**
 * content.js - PromptFence isolated-world relay + banner.
 *
 * The enforcement itself happens in inpage.js (MAIN world), which wraps the
 * page's fetch and intercepts the real prompt-send request. That code runs in
 * the page context and therefore has no access to chrome.* APIs, so it cannot
 * reach the loopback service worker directly. This script is the bridge:
 *
 *   inpage.js  --window.postMessage({__pfDir:"req"})-->  content.js (here)
 *   content.js --chrome.runtime.sendMessage("pf-check")--> service worker
 *   content.js  --window.postMessage({__pfDir:"res"})-->  inpage.js
 *
 * It also owns the small on-page banner shown for warn/block/redact verdicts.
 *
 * PRIVACY: prompt text only transits window.postMessage (scoped to this
 *   origin) and the message to the loopback-only service worker. Never logged.
 *
 * TESTABILITY: the relay and banner functions reference the browser globals
 * (window, document, location, chrome) at call time and are exported for tests;
 * the listener is installed only in a real page context (see install()).
 */

(function () {
  "use strict";

  function failClosed() {
    return {
      action: "block",
      reason: "PromptFence check failed",
      notice:
        "PromptFence could not verify this prompt, so it was blocked. Is the local PromptFence service running?",
      redactions: [],
    };
  }

  // ---- Diagnostics --------------------------------------------------------

  // Deliberately a small copy of the service worker's flag rather than a shared
  // import: this script runs in the isolated world as a classic content script
  // with no module graph in common with background.js, and the extension ships
  // without a build step. Same storage key, so one setting covers both:
  //
  //   chrome.storage.local.set({ pfDebug: true })
  //
  // PRIVACY: prompt text is never passed to these records — only lengths and
  // failure causes. See the file header.
  let debugEnabled = false;
  function setDebug(on) {
    debugEnabled = on === true;
  }
  function log(msg, fields) {
    if (!debugEnabled) return;
    // eslint-disable-next-line no-console
    console.info("[PromptFence] " + msg, fields || {});
  }

  // Reads the flag if storage is reachable. Guarded and never throwing: this
  // bridge must keep relaying verdicts even where storage is unavailable.
  function watchDebugFlag() {
    try {
      const storage =
        typeof chrome !== "undefined" && chrome.storage
          ? chrome.storage
          : null;
      if (!storage || !storage.local || !storage.local.get) return;
      storage.local.get(["pfDebug"], (items) => {
        setDebug(!!items && items.pfDebug === true);
      });
      if (storage.onChanged && storage.onChanged.addListener) {
        storage.onChanged.addListener((changes, area) => {
          if (area === "local" && changes && "pfDebug" in changes) {
            setDebug(changes.pfDebug.newValue === true);
          }
        });
      }
    } catch (_e) {
      // Diagnostics stay off; relaying is unaffected.
    }
  }

  // ---- Bridge: page-world verdict requests -> service worker --------------

  // handleMessage relays one page-world "req" message to the service worker and
  // posts the verdict back to the page (and announces it). Ignores anything that
  // is not our own-window request.
  function handleMessage(e) {
    // Only trust messages from this same window (our MAIN-world hook), not from
    // iframes or other origins.
    if (e.source !== window) return;
    const d = e.data;
    if (!d || d.__pfDir !== "req") return;

    let replied = false;
    const reply = (verdict) => {
      if (replied) return;
      replied = true;
      window.postMessage({ __pfDir: "res", id: d.id, verdict }, location.origin);
      announce(verdict);
    };

    try {
      chrome.runtime.sendMessage(
        { type: "pf-check", text: d.text, host: d.host },
        (verdict) => {
          if (chrome.runtime.lastError || !verdict) {
            // The worker could not be reached or answered with nothing. Every
            // prompt on this page fails closed until it recovers, and the page
            // shows only the generic block notice, so name the cause here.
            log("service worker did not answer", {
              host: d.host,
              last_error: chrome.runtime.lastError
                ? String(chrome.runtime.lastError.message || "unknown")
                : "empty verdict",
            });
            reply(failClosed());
            return;
          }
          reply(verdict);
        }
      );
    } catch (_e) {
      // sendMessage itself threw: almost always "Extension context
      // invalidated", i.e. the extension was reloaded or updated while this
      // page stayed open. The page keeps failing closed until it is reloaded,
      // which is worth stating rather than leaving as a silent block.
      log("cannot reach the extension (context invalidated?)", {
        host: d.host,
        error_name: (_e && _e.name) || "unknown",
      });
      reply(failClosed());
    }
  }

  // Surface the verdict to the user. allow is silent. warn and redact are
  // advisory (the request still went out — redact after rewriting the body to
  // remove the secret). block means inpage.js stopped the request entirely.
  function announce(verdict) {
    if (!verdict) return;
    switch (verdict.action) {
      case "warn":
        showBanner("warn", verdict.notice || verdict.reason || "Proceed with caution.");
        break;
      case "redact":
        showBanner(
          "warn",
          (verdict.notice || verdict.reason || "Sensitive data redacted") +
            " — sent with the secret replaced by [REDACTED]."
        );
        break;
      case "block":
        showBanner(
          "block",
          verdict.notice || verdict.reason || "Blocked by PromptFence policy."
        );
        break;
      default:
        break; // allow: no UI
    }
  }

  // ---- Minimal, dependency-free banner UI ---------------------------------

  let bannerEl = null;
  function showBanner(kind, message) {
    if (!bannerEl) {
      bannerEl = document.createElement("div");
      bannerEl.setAttribute("data-promptfence", "banner");
      Object.assign(bannerEl.style, {
        position: "fixed",
        zIndex: "2147483647",
        left: "50%",
        top: "16px",
        transform: "translateX(-50%)",
        maxWidth: "560px",
        padding: "12px 16px",
        borderRadius: "8px",
        font: "13px/1.4 system-ui, sans-serif",
        boxShadow: "0 4px 16px rgba(0,0,0,.25)",
        cursor: "pointer",
      });
      bannerEl.title = "Click to dismiss";
      bannerEl.addEventListener("click", () => bannerEl.remove());
    }
    const palette = {
      warn: { bg: "#7a5b00", fg: "#fff" },
      block: { bg: "#7a1c1c", fg: "#fff" },
    };
    const p = palette[kind] || palette.block;
    bannerEl.style.background = p.bg;
    bannerEl.style.color = p.fg;
    bannerEl.textContent = "PromptFence: " + message;
    // (Re-)attach; documentElement is always present at document_start.
    document.documentElement.appendChild(bannerEl);
    if (kind === "warn") {
      setTimeout(() => bannerEl && bannerEl.remove(), 6000);
    }
  }

  // resetBanner clears the cached element (used by tests to isolate cases).
  function resetBanner() {
    bannerEl = null;
  }

  // install wires the page-world message listener exactly once.
  function install() {
    if (window.__promptFenceRelayInstalled) return;
    window.__promptFenceRelayInstalled = true;
    window.addEventListener("message", handleMessage);
    watchDebugFlag();
  }

  // Only install in a real page context (window + chrome present). Under a plain
  // module load (tests) these are absent, so requiring this file is inert.
  if (
    typeof window !== "undefined" &&
    typeof window.addEventListener === "function" &&
    typeof chrome !== "undefined"
  ) {
    install();
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      failClosed,
      handleMessage,
      announce,
      showBanner,
      resetBanner,
      install,
      setDebug,
      watchDebugFlag,
    };
  }
})();
