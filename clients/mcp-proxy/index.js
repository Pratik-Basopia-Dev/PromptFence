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
 * message per line, UTF-8). We buffer partial lines and parse per newline.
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
 */

"use strict";

const { spawn } = require("child_process");
const http = require("http");

// ---- Ingest contract ------------------------------------------------------

const INGEST_URL =
  process.env.PROMPTFENCE_INGEST_URL ||
  "http://127.0.0.1:8788/v1/promptfence/check";
const SOURCE = "mcp";
const TIMEOUT_MS = Number(process.env.PROMPTFENCE_TIMEOUT_MS || 3000);
const DEBUG = process.env.PROMPTFENCE_DEBUG === "1";

// JSON-RPC methods whose *request* payloads carry user/prompt-bearing content
// we want to gate. tools/call arguments are the primary exfil surface; a
// prompts/get can also embed user-supplied argument text.
const GATED_METHODS = new Set(["tools/call", "prompts/get"]);

function log(...args) {
  if (DEBUG) process.stderr.write("[promptfence-mcp] " + args.join(" ") + "\n");
}

function die(msg, code) {
  process.stderr.write("[promptfence-mcp] fatal: " + msg + "\n");
  process.exit(code == null ? 1 : code);
}

// ---- Launch downstream server ---------------------------------------------
//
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
  // stdin/stdout piped so we can inspect; stderr inherited so the real server's
  // diagnostics reach the client's logs untouched.
  stdio: ["pipe", "pipe", "inherit"],
  env: process.env,
});

child.on("error", (err) => die("failed to spawn downstream server: " + err.message, 1));
child.on("exit", (code, signal) => {
  log("downstream exited", "code=" + code, "signal=" + signal);
  // Mirror the child's exit so the client sees the server go away.
  process.exit(code == null ? (signal ? 1 : 0) : code);
});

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
 * fail-closed block on any error.
 */
function checkText(text) {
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
      url = new URL(INGEST_URL);
    } catch (_e) {
      resolve(failClosedVerdict("invalid ingest URL"));
      return;
    }

    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port || 80,
        path: url.pathname + url.search,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
          "X-PromptFence-Source": SOURCE,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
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
    req.setTimeout(TIMEOUT_MS, () => {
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

// ---- Content extraction ----------------------------------------------------

/**
 * Pull the checkable text out of a gated JSON-RPC request. We concatenate all
 * string-valued leaves of the params (tool arguments, prompt arguments). This
 * is deliberately broad: better to over-check than to miss an exfil channel.
 * Returns "" when there is nothing to check.
 */
function extractText(msg) {
  const params = msg && msg.params;
  if (!params) return "";
  const parts = [];
  collectStrings(params.arguments, parts);
  // prompts/get and some tools nest content differently; sweep the whole
  // params object as a fallback but skip obviously non-content keys.
  if (parts.length === 0) collectStrings(params, parts);
  return parts.join("\n");
}

function collectStrings(node, out, depth) {
  depth = depth || 0;
  if (depth > 8 || node == null) return; // bound recursion
  if (typeof node === "string") {
    if (node.length > 0) out.push(node);
    return;
  }
  if (Array.isArray(node)) {
    for (const v of node) collectStrings(v, out, depth + 1);
    return;
  }
  if (typeof node === "object") {
    for (const k of Object.keys(node)) {
      // Skip pure identifiers/metadata that are never user content.
      if (k === "name" || k === "uri" || k === "mimeType") continue;
      collectStrings(node[k], out, depth + 1);
    }
  }
}

// ---- JSON-RPC line framing -------------------------------------------------

/**
 * Splits a readable stream of newline-delimited JSON into per-line callbacks.
 * Non-JSON or partial lines are handled gracefully (partial buffered; a line
 * that fails to parse is reported via onRaw so the caller can pass it through).
 */
function makeLineReader(onLine) {
  let buf = "";
  return (chunk) => {
    buf += chunk.toString("utf8");
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      onLine(line);
    }
  };
}

// Tracks in-flight async verdict checks so we do not close the downstream
// server's stdin while a checked message is still waiting to be forwarded.
// (A gated request is forwarded only after its async check resolves; without
// this guard a client that closes stdin promptly could drop that write.)
let pendingChecks = 0;
let clientStdinEnded = false;

function maybeEndChildStdin() {
  if (clientStdinEnded && pendingChecks === 0) {
    try {
      child.stdin.end();
    } catch (_e) {}
  }
}

function writeLineToChild(line) {
  child.stdin.write(line + "\n");
}

function writeLineToClient(line) {
  process.stdout.write(line + "\n");
}

/**
 * Send a JSON-RPC error response back to the client for a blocked request,
 * so the client surfaces a clean error instead of hanging (the request never
 * reaches the downstream server).
 */
function respondBlocked(id, verdict) {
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
  writeLineToClient(JSON.stringify(resp));
}

// ---- client -> server (inspect & gate) ------------------------------------

const onClientLine = makeLineReader((line) => {
  const trimmed = line.trim();
  if (trimmed.length === 0) return; // ignore keepalive blank lines

  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch (_e) {
    // Not JSON we understand. Fail closed on the client->server path: we won't
    // forward opaque bytes to the downstream server. Drop it quietly.
    log("dropping unparseable client line");
    return;
  }

  const method = msg && msg.method;
  const isRequest = method && Object.prototype.hasOwnProperty.call(msg, "id");

  // Pass through anything that is not a gated *request* (notifications,
  // initialize, list operations, responses). Nothing to inspect.
  if (!method || !GATED_METHODS.has(method)) {
    writeLineToChild(line);
    return;
  }

  const text = extractText(msg);
  if (!text) {
    // Gated method but no extractable content => nothing to check.
    writeLineToChild(line);
    return;
  }

  log("checking", method, "bytes=" + Buffer.byteLength(text));

  pendingChecks++;
  checkText(text)
    .then((verdict) => {
      switch (verdict.action) {
        case "allow":
          writeLineToChild(line);
          break;
        case "warn":
          // Forward, but emit the notice to stderr (client log). We cannot
          // inject UI into the MCP stream for a warn without risking protocol
          // confusion, so a log line is the safe surface.
          if (verdict.notice) log("WARN:", verdict.notice);
          writeLineToChild(line);
          break;
        case "redact":
          // Byte-span redactions target the JSON body we posted, not the live
          // JSON-RPC message; applying them safely is not possible here. Per
          // contract we fail closed and block the request.
          if (isRequest) respondBlocked(msg.id, verdict);
          break;
        case "block":
        default:
          if (isRequest) respondBlocked(msg.id, verdict);
          // If it were a notification (no id), silently drop — cannot respond.
          break;
      }
    })
    .catch((err) => {
      // Defensive: checkText never rejects, but never forward on surprise.
      log("check error", err && err.message);
      if (isRequest) respondBlocked(msg.id, failClosedVerdict("internal error"));
    })
    .then(() => {
      // Settled: this check no longer holds the child's stdin open.
      pendingChecks--;
      maybeEndChildStdin();
    });
});

// ---- server -> client (pass through) --------------------------------------

const onServerLine = makeLineReader((line) => {
  // Downstream responses/notifications are not gated; forward verbatim.
  writeLineToClient(line);
});

// ---- Wire the streams ------------------------------------------------------

process.stdin.on("data", onClientLine);
process.stdin.on("end", () => {
  // Client closed. Defer ending the child's stdin until all in-flight verdict
  // checks have drained, so no checked-then-allowed message is lost.
  clientStdinEnded = true;
  maybeEndChildStdin();
});

child.stdout.on("data", onServerLine);

// Keep the process alive on stdin errors rather than forwarding partial data.
process.stdin.on("error", (e) => log("stdin error", e && e.message));
child.stdin.on("error", (e) => log("child stdin error", e && e.message));

log("started; downstream:", serverCmd, serverArgs.join(" "));
