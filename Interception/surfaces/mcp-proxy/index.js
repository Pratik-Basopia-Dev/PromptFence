#!/usr/bin/env node
/**
 * index.js - PromptFence MCP stdio wrapper.
 *
 * A transparent man-in-the-middle for the MCP **stdio** transport. It is
 * launched by an MCP client (Claude Desktop, Cursor, …) in place of a real MCP
 * server via `mcp.json`. It spawns the real downstream server as a child
 * process and shuttles JSON-RPC messages between the client (this process's
 * stdio) and the server (the child's stdio), while inspecting outbound
 * tool-call / prompt content against the PromptFence S0 ingest endpoint and
 * blocking on a block verdict.
 *
 * Data flow:
 *
 *   client(stdin) --> [inspect] --> child(stdin)      # requests we gate
 *   client(stdout) <------------ child(stdout)         # responses, passed through
 *
 * Framing: the MCP stdio transport is newline-delimited JSON (one JSON-RPC
 * message per line, UTF-8). We buffer partial lines and parse per newline. A
 * hard cap on the un-terminated buffer bounds memory against a hostile or
 * runaway newline-free stream (see MAX_LINE_BYTES).
 *
 * Fail-closed: if a message *should* be checked and the ingest check cannot be
 * completed (network error, timeout, non-200, parse failure), we do NOT forward
 * it; we synthesize a JSON-RPC error response to the client instead. Messages
 * that carry no user/prompt content (initialize, list requests, notifications,
 * server->client traffic) are passed through unchanged.
 *
 * PRIVACY: inspected content is sent only to the loopback ingest endpoint and
 * is never logged. Diagnostics on stderr are metadata only (method names,
 * verdict actions, byte counts) and are gated behind PROMPTFENCE_DEBUG.
 *
 * No external dependencies. Node >= 16 (uses global fetch on >= 18; falls back
 * to http on older). Vanilla Node only.
 *
 * TESTABILITY: the pure helpers and the client-line handler are exported (see
 * the module.exports block at the end); all process/stdio/spawn wiring runs
 * only when this file is executed directly (require.main === module).
 */

"use strict";

const { spawn } = require("child_process");
const http = require("http");
const https = require("https");
const { extractLeaves, rewriteWithRedactions } = require("./redact");

// ---- Ingest contract ------------------------------------------------------

const INGEST_URL =
  process.env.PROMPTFENCE_INGEST_URL ||
  "http://127.0.0.1:8788/v1/promptfence/check";
const SOURCE = "mcp";
// The body we POST below is OpenAI-shaped, so the ingest normalizer must be told
// to parse it with the OpenAI parser. Without this header the normalizer picks
// no parser, extracts no prompt spans, and every message is ALLOWed.
const TARGET = "openai";
const TIMEOUT_MS = Number(process.env.PROMPTFENCE_TIMEOUT_MS || 3000);
const DEBUG = process.env.PROMPTFENCE_DEBUG === "1";

// Hard cap on a single un-terminated (newline-free) line. A JSON-RPC message is
// one line; a stream that never sends a newline would otherwise grow the buffer
// without bound (memory-exhaustion DoS). Past this many buffered characters we
// drop the partial and fail closed rather than keep growing. Override for
// unusually large legitimate payloads via PROMPTFENCE_MAX_LINE_BYTES.
const MAX_LINE_BYTES = Number(
  process.env.PROMPTFENCE_MAX_LINE_BYTES || 8 * 1024 * 1024
);

// Hard cap on the verdict body we will buffer from the ingest endpoint. A verdict
// is a few hundred bytes; without a cap a wedged or hostile endpoint that streams
// indefinitely grows `chunks` until this process is OOM-killed, taking the user's
// MCP server with it. Past the cap we abort the request and fail closed.
const MAX_VERDICT_BYTES = 1 * 1024 * 1024;

// Concurrency bounds for outbound checks. Each in-flight check holds a copy of
// the message text plus a socket, so an unbounded count is an unbounded memory
// and fd commitment.
//
// CHECK_PAUSE_AT is soft: at or above it we stop reading the client's stdin, so a
// fast producer is slowed by backpressure instead of piling up work. Reads
// resume once checks drain. CHECK_HARD_LIMIT is the absolute ceiling — lines
// already buffered inside a single stdin chunk are handled after the pause takes
// effect, so a burst can still push past the soft mark; past the hard limit we
// refuse (fail closed) rather than allocate without bound.
const CHECK_PAUSE_AT = Number(process.env.PROMPTFENCE_MAX_INFLIGHT || 8);
const CHECK_HARD_LIMIT = CHECK_PAUSE_AT * 8;

// JSON-RPC methods whose *request* payloads carry user/prompt-bearing content
// we want to gate. tools/call arguments are the primary exfil surface; a
// prompts/get can also embed user-supplied argument text.
const GATED_METHODS = new Set(["tools/call", "prompts/get"]);

function makeLogger(debug) {
  return (...args) => {
    if (debug) process.stderr.write("[promptfence-mcp] " + args.join(" ") + "\n");
  };
}

// Bounds and de-fangs an externally-supplied string before it reaches a log
// line. This log is newline-delimited, so a newline inside a value forges a
// second "[promptfence-mcp] ..." record, and an unbounded value floods the
// client's stderr. Applied to verdict notices (chosen by S1, not by us) and to
// error messages. The Go surfaces pass the same S1 strings through the same
// treatment — see sanitizeLogValue in checksvc. Never applied to prompt text,
// which is not logged at all.
const MAX_LOG_VALUE_LEN = 256;
function sanitizeForLog(s) {
  if (typeof s !== "string") return "";
  const clipped =
    s.length > MAX_LOG_VALUE_LEN ? s.slice(0, MAX_LOG_VALUE_LEN) : s;
  // eslint-disable-next-line no-control-regex
  return clipped.replace(/[\u0000-\u001f\u007f]/g, "");
}

const log = makeLogger(DEBUG);

function die(msg, code) {
  process.stderr.write("[promptfence-mcp] fatal: " + msg + "\n");
  process.exit(code == null ? 1 : code);
}

// ---- Verdict client (loopback POST) ---------------------------------------

function failClosedVerdict(reason) {
  return {
    action: "block",
    reason: reason || "PromptFence check failed",
    notice:
      "PromptFence could not verify this MCP request, so it was blocked. Is the local PromptFence service running?",
    redactions: [],
  };
}

/**
 * POST the given raw text to the ingest endpoint (wrapped OpenAI-style, per
 * contract) and resolve a normalized verdict. Never rejects; resolves a
 * fail-closed block on any error. `ingestUrl`/`timeoutMs` default to the
 * process-wide values but are injectable for tests.
 */
function checkText(text, ingestUrl, timeoutMs) {
  const target = ingestUrl || INGEST_URL;
  const timeout = timeoutMs || TIMEOUT_MS;
  return new Promise((resolve) => {
    if (typeof text !== "string" || text.length === 0) {
      resolve({ action: "allow", reason: "", notice: "", redactions: [] });
      return;
    }

    const body = JSON.stringify({
      model: "unknown",
      messages: [{ role: "user", content: text }],
    });

    let url;
    try {
      url = new URL(target);
    } catch (_e) {
      resolve(failClosedVerdict("invalid ingest URL"));
      return;
    }

    // Pick the transport and default port from the scheme so an https:// ingest
    // URL is honored (an http.request against a TLS listener, or the wrong :80
    // default, would otherwise silently fail closed on every request).
    let transport;
    let defaultPort;
    if (url.protocol === "https:") {
      transport = https;
      defaultPort = 443;
    } else if (url.protocol === "http:") {
      transport = http;
      defaultPort = 80;
    } else {
      resolve(failClosedVerdict("unsupported ingest URL scheme"));
      return;
    }

    const req = transport.request(
      {
        hostname: url.hostname,
        port: url.port || defaultPort,
        path: url.pathname + url.search,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
          "X-PromptFence-Source": SOURCE,
          "X-PromptFence-Target": TARGET,
        },
      },
      (res) => {
        const chunks = [];
        let received = 0;
        let aborted = false;
        res.on("data", (c) => {
          if (aborted) return;
          received += c.length;
          if (received > MAX_VERDICT_BYTES) {
            // Stop reading and fail closed: a verdict this large is not a verdict.
            aborted = true;
            chunks.length = 0;
            req.destroy();
            resolve(failClosedVerdict("ingest response too large"));
            return;
          }
          chunks.push(c);
        });
        res.on("end", () => {
          if (aborted) return;
          const status = res.statusCode;
          // Non-200 and non-403 => failure => fail closed.
          if (status !== 200 && status !== 403) {
            resolve(failClosedVerdict("ingest returned HTTP " + status));
            return;
          }
          let data;
          try {
            data = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch (_e) {
            resolve(failClosedVerdict("ingest returned unreadable body"));
            return;
          }
          resolve(normalizeVerdict(data));
        });
      }
    );

    req.on("error", () => resolve(failClosedVerdict("ingest unreachable")));
    req.setTimeout(timeout, () => {
      req.destroy();
      resolve(failClosedVerdict("ingest timed out"));
    });
    req.end(body);
  });
}

function normalizeVerdict(data) {
  if (!data || typeof data.action !== "string") {
    return failClosedVerdict("malformed verdict");
  }
  const a = data.action;
  if (a !== "allow" && a !== "warn" && a !== "redact" && a !== "block") {
    return failClosedVerdict("unknown action");
  }
  return {
    action: a,
    reason: typeof data.reason === "string" ? data.reason : "",
    notice: typeof data.notice === "string" ? data.notice : "",
    redactions: Array.isArray(data.redactions) ? data.redactions : [],
  };
}

// ---- JSON-RPC line framing -------------------------------------------------

/**
 * Splits a readable stream of newline-delimited JSON into per-line callbacks.
 * Partial lines are buffered until their newline arrives. The buffer is capped
 * at maxLineBytes: a newline-free run longer than that is dropped (and
 * onOverflow, if given, is called) so a runaway stream cannot exhaust memory.
 */
function makeLineReader(onLine, onOverflow, maxLineBytes) {
  const cap = maxLineBytes || MAX_LINE_BYTES;
  let buf = "";
  return (chunk) => {
    buf += chunk.toString("utf8");
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      onLine(line);
    }
    // No newline in sight and the partial has grown past the cap: drop it. We
    // never forward an unbounded partial, so this fails closed for that line.
    if (buf.length > cap) {
      if (onOverflow) onOverflow(buf.length);
      buf = "";
    }
  };
}

/**
 * Send a JSON-RPC error response back to the client for a blocked request,
 * so the client surfaces a clean error instead of hanging (the request never
 * reaches the downstream server). `writeToClient` writes one framed line.
 */
function respondBlocked(id, verdict, writeToClient) {
  const message =
    verdict.reason || verdict.notice || "Blocked by PromptFence policy";
  const resp = {
    jsonrpc: "2.0",
    id: id == null ? null : id,
    error: {
      // -32001: implementation-defined server error (application block).
      code: -32001,
      message: "PromptFence: " + message,
      data: { promptfence: { action: verdict.action } },
    },
  };
  writeToClient(JSON.stringify(resp));
}

// ---- client -> server (inspect & gate) ------------------------------------

/**
 * Inspect one client->server line and route it. `ctx` supplies the collaborators
 * so this stays free of process/stdio globals:
 *   ctx.checkText(text) -> Promise<verdict>
 *   ctx.writeToChild(line)     ctx.writeToClient(line)
 *   ctx.onCheckStart()         ctx.onCheckSettle()      ctx.log(...)
 * Returns the in-flight check Promise when a gated request triggers a check,
 * otherwise undefined (pass-through / drop). Tests await the returned Promise.
 */
function handleClientLine(line, ctx) {
  const trimmed = line.trim();
  if (trimmed.length === 0) return; // ignore keepalive blank lines

  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch (_e) {
    // Not JSON we understand. Fail closed on the client->server path: we won't
    // forward opaque bytes to the downstream server. Drop it quietly.
    ctx.log("dropping unparseable client line");
    return;
  }

  const method = msg && msg.method;
  const isRequest = method && Object.prototype.hasOwnProperty.call(msg, "id");

  // Pass through anything that is not a gated *request* (notifications,
  // initialize, list operations, responses). Nothing to inspect.
  if (!method || !GATED_METHODS.has(method)) {
    ctx.writeToChild(line);
    return;
  }

  const leaves = extractLeaves(msg);
  const text = leaves.map((l) => l.value).join("\n");
  if (!text) {
    // Gated method but no extractable content => nothing to check.
    ctx.writeToChild(line);
    return;
  }

  // Absolute ceiling on concurrent checks. Each one holds a copy of the message
  // text plus a socket, so admitting them without limit lets a flooding client
  // drive this process out of memory. Refusing is the fail-closed answer: the
  // request is never forwarded uninspected.
  if (ctx.atCheckLimit && ctx.atCheckLimit()) {
    ctx.log("refusing", method, "too many checks in flight");
    if (isRequest) {
      respondBlocked(
        msg.id,
        failClosedVerdict("too many requests in flight"),
        ctx.writeToClient
      );
    }
    return;
  }

  ctx.log("checking", method, "bytes=" + Buffer.byteLength(text));

  ctx.onCheckStart();
  return ctx
    .checkText(text)
    .then((verdict) => {
      switch (verdict.action) {
        case "allow":
          ctx.writeToChild(line);
          break;
        case "warn":
          // Forward, but emit the notice to stderr (client log). We cannot
          // inject UI into the MCP stream for a warn without risking protocol
          // confusion, so a log line is the safe surface.
          if (verdict.notice) ctx.log("WARN:", sanitizeForLog(verdict.notice));
          ctx.writeToChild(line);
          break;
        case "redact": {
          // Map the checker's byte spans back onto the live message and rewrite
          // the sensitive leaves in place, then forward the redacted request.
          // If the spans cannot be applied safely, fail closed and block.
          const rewritten = rewriteWithRedactions(
            msg,
            leaves,
            text,
            verdict.redactions
          );
          if (rewritten !== null) {
            if (verdict.notice)
              ctx.log("REDACT:", sanitizeForLog(verdict.notice));
            ctx.writeToChild(rewritten);
          } else if (isRequest) {
            respondBlocked(msg.id, verdict, ctx.writeToClient);
          }
          break;
        }
        case "block":
        default:
          if (isRequest) respondBlocked(msg.id, verdict, ctx.writeToClient);
          // If it were a notification (no id), silently drop — cannot respond.
          break;
      }
    })
    .catch((err) => {
      // Defensive: checkText never rejects, but never forward on surprise.
      ctx.log("check error", sanitizeForLog(err && err.message));
      if (isRequest) {
        respondBlocked(
          msg.id,
          failClosedVerdict("internal error"),
          ctx.writeToClient
        );
      }
    })
    .then(() => {
      // Settled: this check no longer holds the child's stdin open.
      ctx.onCheckSettle();
    });
}

// ---- Process wiring (only when run directly) -------------------------------

function main() {
  // Usage: index.js <server-command> [args...]
  // Everything after argv[2] is the real MCP server command line.
  const serverCmd = process.argv[2];
  const serverArgs = process.argv.slice(3);
  if (!serverCmd) {
    die(
      "no downstream server command given. Usage: index.js <command> [args...]",
      2
    );
  }

  const child = spawn(serverCmd, serverArgs, {
    // stdin/stdout piped so we can inspect; stderr inherited so the real
    // server's diagnostics reach the client's logs untouched.
    stdio: ["pipe", "pipe", "inherit"],
    env: process.env,
  });

  child.on("error", (err) =>
    die("failed to spawn downstream server: " + err.message, 1)
  );
  // "close" (not "exit"): it fires after the child's stdio streams have closed,
  // so every response the server wrote has already reached our reader. Setting
  // exitCode and releasing stdin lets Node exit once our own stdout writes have
  // flushed; process.exit() here would truncate a reply mid-write when stdout is
  // a pipe, which the client sees as a corrupt final JSON-RPC message.
  child.on("close", (code, signal) => {
    log("downstream exited", "code=" + code, "signal=" + signal);
    process.exitCode = code == null ? (signal ? 1 : 0) : code;
    process.stdin.pause();
    process.stdin.destroy();
  });

  // Guard: do not close the downstream server's stdin while a checked message
  // is still waiting to be forwarded (a gated request is forwarded only after
  // its async check resolves; without this a client that closes stdin promptly
  // could drop that write).
  let pendingChecks = 0;
  let clientStdinEnded = false;
  let stdinPaused = false;
  const maybeEndChildStdin = () => {
    if (clientStdinEnded && pendingChecks === 0) {
      try {
        child.stdin.end();
      } catch (_e) {}
    }
  };

  const ctx = {
    checkText: (text) => checkText(text),
    writeToChild: (line) => child.stdin.write(line + "\n"),
    writeToClient: (line) => process.stdout.write(line + "\n"),
    atCheckLimit: () => pendingChecks >= CHECK_HARD_LIMIT,
    onCheckStart: () => {
      pendingChecks++;
      // Backpressure: stop pulling from the client while this many checks are
      // outstanding, so a fast producer cannot grow in-flight work without bound.
      if (!stdinPaused && pendingChecks >= CHECK_PAUSE_AT && !clientStdinEnded) {
        stdinPaused = true;
        process.stdin.pause();
      }
    },
    onCheckSettle: () => {
      pendingChecks--;
      if (stdinPaused && pendingChecks < CHECK_PAUSE_AT) {
        stdinPaused = false;
        process.stdin.resume();
      }
      maybeEndChildStdin();
    },
    log,
  };

  const onClientLine = makeLineReader(
    (line) => handleClientLine(line, ctx),
    (size) => log("dropping oversized client line", "bytes=" + size)
  );
  const onServerLine = makeLineReader(
    // Downstream responses/notifications are not gated; forward verbatim.
    (line) => process.stdout.write(line + "\n"),
    (size) => log("dropping oversized server line", "bytes=" + size)
  );

  process.stdin.on("data", onClientLine);
  process.stdin.on("end", () => {
    // Client closed. Defer ending the child's stdin until all in-flight verdict
    // checks have drained, so no checked-then-allowed message is lost.
    clientStdinEnded = true;
    maybeEndChildStdin();
  });

  child.stdout.on("data", onServerLine);

  // Keep the process alive on stdin errors rather than forwarding partial data.
  process.stdin.on("error", (e) =>
    log("stdin error", sanitizeForLog(e && e.message))
  );
  child.stdin.on("error", (e) =>
    log("child stdin error", sanitizeForLog(e && e.message))
  );

  log("started; downstream:", serverCmd, serverArgs.join(" "));
}

if (require.main === module) {
  main();
}

// ---- Exports (for tests) ---------------------------------------------------

module.exports = {
  INGEST_URL,
  MAX_LINE_BYTES,
  MAX_VERDICT_BYTES,
  CHECK_PAUSE_AT,
  CHECK_HARD_LIMIT,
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
};
