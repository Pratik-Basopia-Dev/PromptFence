"use strict";

// Integration tests for the MCP wrapper's process wiring (main()/die() in
// index.js), which the unit tests deliberately skip. Each test runs index.js as
// a real child process against a stub downstream server and, where a verdict is
// needed, a real loopback ingest endpoint. Run with:
//   node --test

const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const path = require("node:path");
const { spawn } = require("node:child_process");

const INDEX = path.join(__dirname, "index.js");

// A downstream stub: echo every byte of stdin straight back to stdout. Since the
// wrapper forwards client->child and child->client, an echoed non-gated line
// round-trips to the wrapper's own stdout.
const ECHO = "process.stdin.on('data',d=>process.stdout.write(d));";

// runWrapper spawns index.js with the given downstream command line and env.
// Returns { proc, stdout(), stderr(), exited } where exited resolves to the
// child's exit code.
function runWrapper(t, serverArgv, env) {
  const proc = spawn(process.execPath, [INDEX, ...serverArgv], {
    env: { ...process.env, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  let err = "";
  proc.stdout.on("data", (d) => (out += d.toString("utf8")));
  proc.stderr.on("data", (d) => (err += d.toString("utf8")));
  const exited = new Promise((resolve) =>
    proc.on("exit", (code, signal) => resolve(code == null ? signal : code))
  );
  t.after(() => {
    if (proc.exitCode == null && proc.signalCode == null) proc.kill("SIGKILL");
  });
  return { proc, stdout: () => out, stderr: () => err, exited };
}

// waitFor polls predicate() until it is truthy or the deadline passes.
async function waitFor(predicate, ms = 2000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await new Promise((r) => setTimeout(r, 20));
  }
  return false;
}

// startIngest spins a loopback ingest endpoint replying with `reply`.
function startIngest(t, reply) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      res.statusCode = reply.status;
      res.end(reply.body);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      t.after(() => server.close());
      resolve(`http://127.0.0.1:${server.address().port}/v1/promptfence/check`);
    });
  });
}

test("exits 2 with a usage message when no downstream command is given", async (t) => {
  const w = runWrapper(t, []);
  const code = await w.exited;
  assert.strictEqual(code, 2);
  assert.match(w.stderr(), /no downstream server command/);
});

test("exits 1 when the downstream server cannot be spawned", async (t) => {
  const w = runWrapper(t, ["this-command-does-not-exist-pf"]);
  const code = await w.exited;
  assert.strictEqual(code, 1);
  assert.match(w.stderr(), /failed to spawn downstream server/);
});

test("passes a non-gated message through to the downstream and mirrors its exit", async (t) => {
  const w = runWrapper(t, [process.execPath, "-e", ECHO]);
  const line = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" });
  w.proc.stdin.write(line + "\n");
  const seen = await waitFor(() => w.stdout().includes('"initialize"'));
  assert.ok(seen, "non-gated line should round-trip through the echo downstream");
  // Closing our stdin drains to the child; the echo child then exits 0 and the
  // wrapper mirrors that.
  w.proc.stdin.end();
  assert.strictEqual(await w.exited, 0);
});

test("blocks a gated request and replies to the client without forwarding", async (t) => {
  const ingest = await startIngest(t, {
    status: 403,
    body: JSON.stringify({ action: "block", reason: "policy" }),
  });
  const w = runWrapper(t, [process.execPath, "-e", ECHO], {
    PROMPTFENCE_INGEST_URL: ingest,
  });
  const call = JSON.stringify({
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: { name: "fs", arguments: { note: "leak this" } },
  });
  w.proc.stdin.write(call + "\n");
  const seen = await waitFor(() => w.stdout().includes("-32001"));
  assert.ok(seen, "client should receive a JSON-RPC block error");
  const resp = JSON.parse(w.stdout().trim());
  assert.strictEqual(resp.id, 7);
  assert.match(resp.error.message, /policy/);
  // The blocked call must never have reached the echo downstream.
  assert.doesNotMatch(w.stdout(), /"tools\/call"/);
});
