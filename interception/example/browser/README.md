# Browser example (Web AI apps surface)

**Surface:** web AI apps (ChatGPT, Claude.ai, Gemini, …) · **Config key:**
`capture.browser` · **Ingest:** `127.0.0.1:8788` · cert-free · **Architecture:**
[`../../docs/browser-interception.md`](../../docs/browser-interception.md)

The Manifest V3 extension ([`../../surfaces/browser-ext/`](../../surfaces/browser-ext/))
hooks the "send prompt" gesture on supported sites, checks the pending prompt
against the ingest endpoint, and enforces the verdict **before** the prompt
leaves the browser. This surface runs *in the browser*, so there is no shell
script to run — you load the extension and try it on a real site.

## Run it

1. Start the two processes (see [`../README.md`](../README.md)) with
   `capture.browser` enabled (ingest on `127.0.0.1:8788`).
2. Load the extension (unpacked):
   - **Chrome / Edge** — open `chrome://extensions`, enable **Developer mode**,
     **Load unpacked**, and select
     [`../../surfaces/browser-ext/`](../../surfaces/browser-ext/).
   - **Firefox** — open `about:debugging#/runtime/this-firefox`, **Load
     Temporary Add-on**, and select `manifest.json` in that directory.
3. Open a supported site (e.g. ChatGPT) and send a prompt containing
   `CONFIDENTIAL`. The send is **suppressed** and the block reason is shown.
   - A prompt mentioning `internal` shows a **WARN** banner, then sends.
   - A benign prompt sends unchanged (**ALLOW**).

See the extension's own [README](../../surfaces/browser-ext/README.md) for the
supported-site list, the ingest contract, and per-site selector tuning.
