/**
 * inpage.js - PromptFence MAIN-world network interceptor.
 *
 * Runs in the PAGE's JavaScript context (manifest content_scripts "world":
 * "MAIN", injected at document_start so we wrap fetch BEFORE the site's bundle
 * captures a reference to it). This is the enforcement point: instead of
 * guessing which button or key triggers a send (brittle, per-site DOM), we
 * intercept the actual outbound request the app makes to its own backend when
 * it sends a prompt. Every send path — Enter, the arrow button, keyboard
 * shortcuts, retries — funnels through the same request, so one hook covers
 * them all.
 *
 * FLOW
 *   patched fetch -> is this a known prompt-send request for this site?
 *     -> read the prompt text out of the request body
 *     -> ask the isolated content script for a verdict (it relays to the
 *        loopback service worker; MAIN world has no chrome.* access)
 *     -> allow/warn: call the real fetch; block/redact: reject the request.
 *
 * FAIL-CLOSED: if a request is identified as an in-scope prompt-send but cannot
 * be inspected (Request construction fails) or a verdict cannot be obtained
 * (timeout, no reply), we block rather than forward it uninspected.
 *
 * PRIVACY: the prompt text is passed to the isolated world via
 *   window.postMessage scoped to the page's own origin. The page already owns
 *   this text (it is the thing being sent), so this introduces no new exposure.
 *   Nothing is logged.
 *
 * TESTABILITY: the per-provider recognizers, the verdict channel, and the fetch
 * wrapper are exported as pure factories; the page wiring runs only in a real
 * MAIN-world context (see install()).
 */

(function () {
  "use strict";

  // safeParseJSON parses a request body once; the wrapper hands the parsed
  // object to both extract and rewrite so the body is never parsed twice.
  function safeParseJSON(bodyText) {
    try {
      return JSON.parse(bodyText);
    } catch (_e) {
      return null;
    }
  }

  // ---- Per-provider send recognition -------------------------------------
  //
  // For each supported site: isSend(url) decides whether a POST is a
  // prompt-submission to the site's backend, extract(obj) pulls the user's
  // prompt out of the parsed request body, and rewrite(obj, newText) mutates
  // that same object and re-serializes it. Body schemas change far less often
  // than DOM, and when a site does change we edit one entry here.

  function chatgpt() {
    return {
      isSend(url) {
        // The web client streams a turn by POSTing to a *conversation endpoint.
        // e.g. /backend-api/conversation, /backend-api/f/conversation.
        return url.includes("/backend-api/") && url.includes("conversation");
      },
      extract(obj) {
        // Body: { action, messages: [{ author:{role}, content:{content_type,
        // parts:[...]} }], ... }. We take the text parts of the last user
        // message — that is the new prompt being sent.
        if (!obj || !Array.isArray(obj.messages)) return "";
        let text = "";
        for (const m of obj.messages) {
          const role = m && m.author && m.author.role;
          if (role !== "user") continue;
          const c = m.content;
          if (c && Array.isArray(c.parts)) {
            const parts = c.parts.filter((p) => typeof p === "string");
            if (parts.length) text = parts.join("\n");
          }
        }
        return text;
      },
      rewrite(obj, newText) {
        // Replace the last user message's text parts with the redacted text and
        // return the new body. Returns null if the shape is unexpected.
        if (!obj || !Array.isArray(obj.messages)) return null;
        let lastUser = null;
        for (const m of obj.messages) {
          if (m && m.author && m.author.role === "user") lastUser = m;
        }
        if (!lastUser || !lastUser.content) return null;
        lastUser.content.parts = [newText];
        try {
          return JSON.stringify(obj);
        } catch (_e) {
          return null;
        }
      },
    };
  }

  function claude() {
    return {
      isSend(url) {
        // claude.ai posts the prompt to a completion endpoint.
        return (
          url.includes("/completion") ||
          url.includes("/append_message") ||
          url.includes("/retry_completion")
        );
      },
      extract(obj) {
        // Body carries the prompt in a top-level "prompt" string.
        if (obj && typeof obj.prompt === "string") return obj.prompt;
        return "";
      },
      rewrite(obj, newText) {
        if (!obj || typeof obj.prompt !== "string") return null;
        obj.prompt = newText;
        try {
          return JSON.stringify(obj);
        } catch (_e) {
          return null;
        }
      },
    };
  }

  const PROVIDER_FACTORIES = {
    "chatgpt.com": chatgpt,
    "chat.openai.com": chatgpt,
    "claude.ai": claude,
  };

  // providerFor returns a fresh provider recognizer for a host, or null if the
  // host is not a configured surface.
  function providerFor(host) {
    const factory = PROVIDER_FACTORIES[host];
    return factory ? factory() : null;
  }

  function blockVerdict(reason) {
    return { action: "block", reason, notice: "", redactions: [] };
  }

  // ---- Verdict channel (MAIN world <-> isolated content script) ----------

  // makeVerdictChannel wires the postMessage round-trip to the isolated world.
  // It installs the response listener on `win` and returns askVerdict(text),
  // which resolves with the verdict (or a fail-closed block on timeout).
  function makeVerdictChannel(win, origin, host, timeoutMs) {
    let seq = 0;
    const pending = new Map();

    win.addEventListener("message", (e) => {
      if (e.source !== win) return;
      const d = e.data;
      if (!d || d.__pfDir !== "res") return;
      const cb = pending.get(d.id);
      if (cb) {
        pending.delete(d.id);
        cb(d.verdict || blockVerdict("PromptFence returned no verdict"));
      }
    });

    function askVerdict(text) {
      return new Promise((resolve) => {
        const id = "pf-" + ++seq;
        const timer = setTimeout(() => {
          if (pending.has(id)) {
            pending.delete(id);
            resolve(blockVerdict("PromptFence verdict timed out"));
          }
        }, timeoutMs);
        pending.set(id, (v) => {
          clearTimeout(timer);
          resolve(v);
        });
        win.postMessage({ __pfDir: "req", id, text, host }, origin);
      });
    }

    return { askVerdict };
  }

  // ---- fetch hook ---------------------------------------------------------

  // makeFetchWrapper returns the replacement for window.fetch. deps:
  //   originalFetch  the bound real fetch to forward through
  //   provider       the recognizer for this host (isSend/extract/rewrite)
  //   askVerdict     (text) => Promise<verdict>
  function makeFetchWrapper(deps) {
    const { originalFetch, provider, askVerdict } = deps;

    return async function (input, init) {
      // Cheap pre-check without consuming any request body.
      let url = "";
      let method = "GET";
      try {
        url = typeof input === "string" ? input : (input && input.url) || "";
        method = (
          (init && init.method) ||
          (input && input.method) ||
          "GET"
        ).toUpperCase();
      } catch (_e) {
        // Could not even classify the request; it is not identified as a send,
        // so forwarding is safe.
        return originalFetch(input, init);
      }

      if (method !== "POST" || !provider.isSend(url)) {
        return originalFetch(input, init);
      }

      // It is a prompt-send request. Normalize to a Request so we can read the
      // body once (clone) and still forward the untouched request afterward.
      let req;
      try {
        req = new Request(input, init);
      } catch (_e) {
        // We have ALREADY classified this as an in-scope prompt-send POST. If we
        // cannot construct a Request to inspect it, we must NOT forward it —
        // forwarding here would be a fail-OPEN hole in the enforcement layer.
        // Fail closed: reject the send the same way a block verdict does.
        throw new DOMException(
          "PromptFence could not inspect this request",
          "AbortError"
        );
      }

      let bodyText = "";
      try {
        bodyText = await req.clone().text();
      } catch (_e) {
        bodyText = "";
      }

      // Parse the body ONCE and hand the object to both extract and rewrite,
      // rather than re-parsing on the redact path.
      const parsedBody = safeParseJSON(bodyText);

      let prompt = "";
      if (parsedBody !== null) {
        try {
          prompt = provider.extract(parsedBody) || "";
        } catch (_e) {
          prompt = "";
        }
      }

      if (!prompt.trim()) {
        // We ALREADY classified this as an in-scope prompt-send. Getting no
        // prompt out of a NON-EMPTY body means either the body was not JSON, or
        // our reader is out of sync with the site (schema drift), or the payload
        // was obfuscated. Forwarding it uninspected would be a fail-OPEN hole in
        // the enforcement layer — the exact case where DLP silently stops
        // working after a provider changes its wire shape. Fail closed instead.
        const hasBody = bodyText.trim().length > 0;
        if (hasBody) {
          throw new DOMException(
            "PromptFence could not inspect this request",
            "AbortError"
          );
        }
        // A genuinely empty body carries nothing to inspect or leak; forward it.
        return originalFetch(req);
      }

      const verdict = await askVerdict(prompt);

      if (verdict.action === "block") {
        // Reject the send. AbortError is what the site's own fetch code expects
        // for a cancelled request, so this is the least disruptive way to stop it.
        throw new DOMException(
          verdict.reason || "Blocked by PromptFence",
          "AbortError"
        );
      }

      if (verdict.action === "redact") {
        // Rewrite the outgoing request so the provider receives the redacted
        // prompt (secret replaced with the placeholder) instead of the original.
        const newBody =
          typeof verdict.redactedText === "string"
            ? provider.rewrite(parsedBody, verdict.redactedText)
            : null;
        if (newBody === null) {
          // We were told to redact but cannot rewrite safely — fail closed.
          throw new DOMException(
            "PromptFence could not redact this request",
            "AbortError"
          );
        }
        // Preserve method/headers; swap in the redacted body.
        return originalFetch(new Request(req, { body: newBody }));
      }

      // allow / warn: let the real request go out. (The banner for warn/redact is
      // shown by the isolated content script when it relays the verdict.)
      return originalFetch(req);
    };
  }

  // install wraps window.fetch for the current host exactly once. A no-op on an
  // unconfigured host (fetch is left untouched).
  function install() {
    if (window.__promptFenceInpageInstalled) return;
    window.__promptFenceInpageInstalled = true;

    const host = location.hostname;
    const provider = providerFor(host);
    if (!provider) return; // Not a configured surface; leave fetch untouched.

    // Unconditional: this is the one line that tells a user whether the
    // extension is wired into this page at all, and it must be readable before
    // anyone knows to turn diagnostics on. It names the host, nothing else.
    // eslint-disable-next-line no-console
    console.info("PromptFence: network interceptor active on " + host);

    const { askVerdict } = makeVerdictChannel(window, location.origin, host, 6000);
    const originalFetch = window.fetch.bind(window);
    window.fetch = makeFetchWrapper({ originalFetch, provider, askVerdict });
  }

  // Only wire the page in a real MAIN-world context. Under a plain module load
  // (tests) window/location are absent, so requiring this file is inert.
  if (
    typeof window !== "undefined" &&
    typeof location !== "undefined" &&
    typeof window.fetch === "function"
  ) {
    install();
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      chatgpt,
      claude,
      providerFor,
      blockVerdict,
      safeParseJSON,
      makeVerdictChannel,
      makeFetchWrapper,
      install,
    };
  }
})();
