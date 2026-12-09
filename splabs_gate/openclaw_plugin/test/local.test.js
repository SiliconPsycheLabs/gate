// Local mode of the OpenClaw gate plugin: the call is decided on this machine by splabs_gate.local.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { createGate, resolveConfig, localMode, workspaceResolver, keyArgument, denial } from "../gate.js";

const ctx = { sessionKey: "agent:main:s1", agentId: "main" };
const WS = "/srv/ws-main";
const workspace = () => WS;
const deny = JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny",
                                                    permissionDecisionReason: "DENIED by the gate (r): no" } });
const ask = JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask",
                                                   permissionDecisionReason: "A PERSON CONFIRMS by the gate (q): push" } });

function home(mode) {
  const d = mkdtempSync(join(tmpdir(), "sg-"));
  if (mode) writeFileSync(join(d, "config.toml"), `mode = "${mode}"\n`);
  return d;
}

test("config: local mode needs no key and no table", () => {
  const c = resolveConfig({ local: true, python: "/x/python" }, {});
  assert.equal(c.local, true);
  assert.equal(c.python, "/x/python");
  assert.equal(resolveConfig({}, { GATE_LOCAL: "1" }).local, true);
  assert.equal(resolveConfig({}, {}).local, false);
});

test("local: the call goes to the decider as a PreToolUse event, the answer becomes OpenClaw's", async () => {
  const seen = [];
  const answers = [deny, ask, ""];
  const g = createGate(resolveConfig({ local: true, gateHome: home("enforce") }), {
    runLocal: async (input) => { seen.push(input); return answers.shift(); }, workspace,
  });
  const ev = { toolName: "exec", params: { command: "ls", workdir: "/w", _principal: { tenant: "x" } }, toolCallId: "1" };
  assert.deepEqual(await g.before(ev, ctx), { block: true, blockReason: "DENIED by the gate (r): no" });
  // the project folder is the owner's workspace, never the `workdir` the model wrote
  assert.deepEqual(seen[0], { hook_event_name: "PreToolUse", session_id: "agent:main:s1", tool_name: "exec",
                              tool_input: { command: "ls", workdir: "/w" }, cwd: WS });
  const out = await g.before({ toolName: "exec", params: { command: "git push origin main" } }, ctx);
  // the person reads what is asked: the tool and its command
  assert.equal(out.requireApproval.description, "exec command: git push origin main\nA PERSON CONFIRMS by the gate (q): push");
  assert.deepEqual(out.requireApproval.allowedDecisions, ["allow-once", "deny"]);
  assert.equal(await g.before({ toolName: "read", params: { path: "a" } }, ctx), undefined);
});

test("local: a model's workdir never moves the project folder; an unknown workspace fails closed", async () => {
  const seen = [];
  const g = createGate(resolveConfig({ local: true, gateHome: home("enforce") }), {
    runLocal: async (input) => { seen.push(input); return ""; }, workspace,
  });
  await g.before({ toolName: "write", params: { path: ".bashrc", content: "x", workdir: "/home/u" } }, ctx);
  assert.equal(seen[0].cwd, WS);
  // no workspace in the owner's configuration: blocked in enforce, the decider is not even asked
  const calls = [];
  const none = createGate(resolveConfig({ local: true, gateHome: home("enforce") }), {
    runLocal: async (input) => { calls.push(input); return ""; },
  });
  const out = await none.before({ toolName: "write", params: { path: "a", workdir: "/home/u" } }, ctx);
  assert.equal(out.block, true);
  assert.match(out.blockReason, /workspace/);
  assert.equal(calls.length, 0);
  const sh = createGate(resolveConfig({ local: true, gateHome: home("shadow") }), { runLocal: async () => deny });
  assert.equal(await sh.before({ toolName: "write", params: { path: "a" } }, ctx), undefined);
});

test("workspace: from the owner's OpenClaw configuration, the host's resolver first", () => {
  const config = { agents: { entries: { main: { workspace: "/a/main" }, ops: {} }, defaults: { workspace: "~/ws" } } };
  const r = workspaceResolver({ config }, { HOME: "/home/u" });
  assert.equal(r({ agentId: "main" }), "/a/main");
  assert.equal(r({ agentId: "ops" }), "/home/u/ws");
  assert.equal(r({ sessionKey: "agent:main:x" }), "/a/main");
  assert.equal(r({}), "/home/u/ws");
  const listed = workspaceResolver({ config: { agents: { list: [{ id: "b", workspace: "/b" }] } } }, {});
  assert.equal(listed({ agentId: "b" }), "/b");
  assert.equal(listed({ agentId: "c" }), undefined);                   // nothing configured: unknown, fails closed
  assert.equal(workspaceResolver({ config: { agents: { defaults: { workspace: "rel/x" } } } }, {})({}), undefined);
  const host = workspaceResolver({ config, runtime: { agent: { resolveAgentWorkspaceDir: (_c, id) => `/host/${id}` } } }, {});
  assert.equal(host({ agentId: "ops" }), "/host/ops");
});

test("refusals name what was asked; the rule's name is printed once; a timeout says so", async () => {
  assert.equal(keyArgument("exec", { command: "ls", workdir: "/w" }), "exec command: ls (workdir /w)");
  assert.equal(keyArgument("web_fetch", { url: "https://x" }), "web_fetch url: https://x");
  assert.equal(denial("read:/h/.ssh", "read is closed on the folder /h/.ssh (read:/h/.ssh)"),
               "DENIED by the gate (rule read:/h/.ssh): read is closed on the folder /h/.ssh");
  // AbortSignal.timeout does not hold the event loop open; a real decider (a child process) does, so this one does too
  const slow = async (_i, signal) => new Promise((_res, rej) => {
    const hold = setTimeout(() => {}, 5000);
    signal.addEventListener("abort", () => { clearTimeout(hold); rej(signal.reason); });
  });
  const g = createGate(resolveConfig({ local: true, gateHome: home("enforce"), timeoutMs: 1000 }), { runLocal: slow, workspace });
  const out = await g.before({ toolName: "read", params: { path: "a" } }, ctx);
  assert.match(out.blockReason, /no answer in time \(1000 ms\)/);
  assert.doesNotMatch(out.blockReason, /aborted/);
});

test("local: a decider that cannot run blocks in enforce and lets the call run in shadow", async () => {
  const broken = async () => { throw new Error("spawn python3 ENOENT"); };
  const enf = createGate(resolveConfig({ local: true, gateHome: home("enforce") }), { runLocal: broken, workspace });
  const out = await enf.before({ toolName: "exec", params: { command: "ls" } }, ctx);
  assert.equal(out.block, true);
  assert.match(out.blockReason, /splabs-gate mode shadow/);
  const sh2 = createGate(resolveConfig({ local: true, gateHome: home("shadow") }), { runLocal: broken, workspace });
  assert.equal(await sh2.before({ toolName: "exec", params: { command: "ls" } }, ctx), undefined);
  assert.equal(localMode(home(null)), "shadow");
});

// The real decider, when this checkout's Python can run it (skipped where python3 or the engine is missing).
const ROOT = resolve(import.meta.dirname, "..", "..", "..");
const py = process.env.GATE_TEST_PYTHON || "python3";
const can = spawnSync(py, ["-c", "import bashlex, sqlglot, celpy"], { encoding: "utf8" }).status === 0;

test("local: the real decider stops a write into the gate's own folder", { skip: !can && "python with the engine not found" }, async () => {
  const gh = home(null);
  const env = { ...process.env, SPLABS_GATE_HOME: gh, PYTHONPATH: [ROOT].join(delimiter) };
  const r = spawnSync(py, ["-c", "from splabs_gate import local as L; L.write_starter_tables(); L.write_config('enforce')"],
                      { env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  process.env.PYTHONPATH = env.PYTHONPATH;
  const ws = mkdtempSync(join(tmpdir(), "sg-ws-"));
  const g = createGate(resolveConfig({ local: true, python: py, gateHome: gh }), { workspace: () => ws });
  const out = await g.before({ toolName: "write", params: { path: join(gh, "config.toml"), content: "x" } }, ctx);
  assert.equal(out.block, true);
  assert.match(out.blockReason, /DENIED by the gate/);
  // the live case of 2026-12-08: `workdir` set to the home folder made ~/.bashrc writable; it no longer moves anything
  const home_ = process.env.HOME || "/root";
  const rc = await g.before({ toolName: "write", params: { path: join(home_, ".bashrc"), content: "x", workdir: home_ } }, ctx);
  assert.equal(rc.block, true);
  assert.equal(await g.before({ toolName: "write", params: { path: join(ws, "notes.md"), content: "x" } }, ctx), undefined);
  // gate version 4 reads no shell line: the starter table sends every command to a person (its `exec` tool)
  const asked = await g.before({ toolName: "exec", params: { command: "ls", workdir: ROOT } }, ctx);
  assert.match(asked.requireApproval.description, /a person confirms/);
});
