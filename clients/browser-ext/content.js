/**
 * content.js - PromptFence content script.
 *
 * Intercepts the "submit prompt" gesture on supported web-AI apps, extracts
 * the pending prompt text, asks the service worker for a verdict, and enforces
 * it BEFORE the app is allowed to send.
 *
 * DESIGN NOTES
 *   - Web AI apps are SPAs with bespoke, frequently-changing DOM. There is no
 *     stable, cross-site "send" event, so interception is necessarily
 *     best-effort and per-site. We centralize the site quirks in SITES below;
 *     tuning a site means editing one entry, not the control flow.
 *   - We hook at the *capture* phase for Enter-key and click on the composer,
 *     stop propagation while we await the verdict, then re-dispatch a trusted
 *     replay only on allow/warn. Because a synthetic event cannot be marked
 *     trusted, we instead gate by intercept-then-resubmit: we call the site's
 *     own submit path once cleared. See resubmit().
 *   - Fail-closed: if we cannot obtain an allow/warn verdict, we block the
 *     gesture and show a blocking overlay.
 *
 * PRIVACY: prompt text lives only in local variables and the message to the
 *   (loopback-only) service worker. It is never logged.
 */

(() => {
  "use strict";

  const HOST = location.hostname;

  // Guard: run once even if injected twice (SPA soft-navigations, etc.).
  if (window.__promptFenceInstalled) return;
  window.__promptFenceInstalled = true;

  // ---- Per-site configuration --------------------------------------------
  //
  // Each site describes how to (a) find the composer element and (b) read its
  // text. `composer` is a CSS selector for the editable input. `readText`
  // pulls the plaintext out of it. `submitSelector` (optional) is the send
  // button we click to resubmit after clearance.
  const SITES = {
    "chatgpt.com": {
      composer: 'textarea, div[contenteditable="true"]#prompt-textarea, div[contenteditable="true"]',
      submitSelector: 'button[data-testid="send-button"]',
    },
    "chat.openai.com": {
      composer: 'textarea, div[contenteditable="true"]#prompt-textarea, div[contenteditable="true"]',
      submitSelector: 'button[data-testid="send-button"]',
    },
    "claude.ai": {
      composer: 'div[contenteditable="true"].ProseMirror, div[contenteditable="true"]',
      submitSelector: 'button[aria-label="Send message"], button[aria-label="Send Message"]',
    },
    "gemini.google.com": {
      composer: 'div[contenteditable="true"], rich-textarea div[contenteditable="true"]',
      submitSelector: 'button[aria-label*="Send"]',
    },
    "copilot.microsoft.com": {
      composer: 'textarea, div[contenteditable="true"]',
      submitSelector: 'button[aria-label*="Submit"], button[type="submit"]',
    },
    "www.perplexity.ai": {
      composer: 'textarea, div[contenteditable="true"]',
      submitSelector: 'button[aria-label*="Submit"]',
    },
    "perplexity.ai": {
      composer: 'textarea, div[contenteditable="true"]',
      submitSelector: 'button[aria-label*="Submit"]',
    },
  };

  const site = SITES[HOST];
  if (!site) return; // Not a configured surface; do nothing.

  // Tracks the last text we cleared so a resubmit does not re-trigger a check
  // in an infinite loop.
  let clearedText = null;

  // ---- Text extraction ----------------------------------------------------

  function readComposerText(el) {
    if (!el) return "";
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      return el.value || "";
    }
    // contenteditable: innerText preserves the user-visible line breaks.
    return el.innerText || el.textContent || "";
  }

  function findComposer(fromNode) {
    // Prefer the element that received the gesture if it matches; else query.
    if (fromNode && fromNode.closest) {
      const near = fromNode.closest(site.composer);
      if (near) return near;
    }
    return document.querySelector(site.composer);
  }

  // ---- Verdict request ----------------------------------------------------

  function requestVerdict(text) {
    return new Promise((resolve) => {
      let settled = false;
      // Belt-and-suspenders timeout in case the worker never replies.
      const t = setTimeout(() => {
        if (!settled) {
          settled = true;
          resolve(failClosed());
        }
      }, 5000);
      try {
        chrome.runtime.sendMessage(
          { type: "pf-check", text, host: HOST },
          (verdict) => {
            if (settled) return;
            settled = true;
            clearTimeout(t);
            // chrome.runtime.lastError => worker gone; fail closed.
            if (chrome.runtime.lastError || !verdict) {
              resolve(failClosed());
              return;
            }
            resolve(verdict);
          }
        );
      } catch (_e) {
        if (!settled) {
          settled = true;
          clearTimeout(t);
          resolve(failClosed());
        }
      }
    });
  }

  function failClosed() {
    return {
      action: "block",
      reason: "PromptFence check failed",
      notice:
        "PromptFence could not verify this prompt, so it was blocked. Is the local PromptFence service running?",
      redactions: [],
    };
  }

  // ---- Enforcement --------------------------------------------------------

  // Guards against overlapping checks (user hammering Enter).
  let checking = false;

  async function guardSubmit(evt, composer) {
    const text = readComposerText(composer).trim();

    // Nothing to check, or this is our own post-clearance resubmit.
    if (!text || text === clearedText) {
      clearedText = null;
      return; // let the native gesture proceed
    }
    if (checking) {
      // Already awaiting a verdict; swallow the duplicate gesture.
      evt.preventDefault();
      evt.stopImmediatePropagation();
      return;
    }

    // Intercept: stop the native send until we have a verdict.
    evt.preventDefault();
    evt.stopImmediatePropagation();
    checking = true;

    let verdict;
    try {
      verdict = await requestVerdict(text);
    } catch (_e) {
      verdict = failClosed();
    } finally {
      checking = false;
    }

    switch (verdict.action) {
      case "allow":
        resubmit(composer, text);
        break;
      case "warn":
        showBanner(
          "warn",
          verdict.notice || verdict.reason || "Proceed with caution."
        );
        resubmit(composer, text);
        break;
      case "redact":
        // A content script cannot safely apply the server's byte-span
        // redactions (offsets are into the JSON body we posted, not into the
        // live composer DOM). Per contract we therefore fail closed and tell
        // the user to remove the sensitive content themselves.
        showBanner(
          "block",
          verdict.notice ||
            "Sensitive content detected. Remove it before sending — PromptFence cannot auto-redact in the browser."
        );
        break;
      case "block":
      default:
        showBanner(
          "block",
          verdict.reason || verdict.notice || "Blocked by PromptFence policy."
        );
        break;
    }
  }

  /**
   * Re-triggers the site's native send now that the prompt is cleared. We set
   * `clearedText` so the replayed gesture is recognized and passed through.
   */
  function resubmit(composer, text) {
    clearedText = text;
    const btn =
      (site.submitSelector && document.querySelector(site.submitSelector)) ||
      null;
    if (btn && !btn.disabled) {
      btn.click();
      return;
    }
    // Fallback: dispatch an Enter keydown on the composer. Not trusted, so some
    // frameworks ignore it; this is one of the documented per-site tuning gaps.
    composer.dispatchEvent(
      new KeyboardEvent("keydown", {
        key: "Enter",
        code: "Enter",
        keyCode: 13,
        which: 13,
        bubbles: true,
        cancelable: true,
      })
    );
  }

  // ---- Gesture hooks ------------------------------------------------------

  // Enter-to-send (without Shift, which inserts a newline in every target app).
  document.addEventListener(
    "keydown",
    (evt) => {
      if (evt.key !== "Enter" || evt.shiftKey || evt.isComposing) return;
      const composer = findComposer(evt.target);
      if (!composer) return;
      // Only intercept when the gesture originates in the composer.
      if (evt.target !== composer && !composer.contains(evt.target)) return;
      guardSubmit(evt, composer);
    },
    true // capture phase: run before the app's own listener
  );

  // Click-to-send on the send button.
  document.addEventListener(
    "click",
    (evt) => {
      if (!site.submitSelector) return;
      const btn = evt.target && evt.target.closest
        ? evt.target.closest(site.submitSelector)
        : null;
      if (!btn) return;
      const composer = findComposer(null);
      if (!composer) return;
      guardSubmit(evt, composer);
    },
    true
  );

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
      document.documentElement.appendChild(bannerEl);
    }
    const palette = {
      warn: { bg: "#7a5b00", fg: "#fff" },
      block: { bg: "#7a1c1c", fg: "#fff" },
    };
    const p = palette[kind] || palette.block;
    bannerEl.style.background = p.bg;
    bannerEl.style.color = p.fg;
    bannerEl.textContent = "PromptFence: " + message;
    document.documentElement.appendChild(bannerEl); // re-attach if removed
    if (kind === "warn") {
      setTimeout(() => bannerEl && bannerEl.remove(), 6000);
    }
  }
})();
