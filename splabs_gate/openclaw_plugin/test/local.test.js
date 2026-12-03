// Local mode of the OpenClaw gate plugin: the call is decided on this machine by splabs_gate.local.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { createGate, resolveConfig, localMode } from "../gate.js";

const ctx = { sessionKey: "agent:main:s1", agentId: "main" };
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
    runLocal: async (input) => { seen.push(input); return answers.shift(); },
  });
  const ev = { toolName: "exec", params: { command: "ls", workdir: "/w", _principal: { tenant: "x" } }, toolCallId: "1" };
  assert.deepEqual(await g.before(ev, ctx), { block: true, blockReason: "DENIED by the gate (r): no" });
  assert.deepEqual(seen[0], { hook_event_name: "PreToolUse", session_id: "agent:main:s1", tool_name: "exec",
                              tool_input: { command: "ls", workdir: "/w" }, cwd: "/w" });
  const out = await g.before({ toolName: "exec", params: { command: "git push origin main" } }, ctx);
  assert.equal(out.requireApproval.description, "A PERSON CONFIRMS by the gate (q): push");
  assert.deepEqual(out.requireApproval.allowedDecisions, ["allow-once", "deny"]);
  assert.equal(await g.before({ toolName: "read", params: { path: "a" } }, ctx), undefined);
});

test("local: a decider that cannot run blocks in enforce and lets the call run in shadow", async () => {
  const broken = async () => { throw new Error("spawn python3 ENOENT"); };
  const enf = createGate(resolveConfig({ local: true, gateHome: home("enforce") }), { runLocal: broken });
  const out = await enf.before({ toolName: "exec", params: { command: "ls" } }, ctx);
  assert.equal(out.block, true);
  assert.match(out.blockReason, /splabs-gate mode shadow/);
  const sh = createGate(resolveConfig({ local: true, gateHome: home("shadow") }), { runLocal: broken });
  assert.equal(await sh.before({ toolName: "exec", params: { command: "ls" } }, ctx), undefined);
  assert.equal(localMode(home(null)), "shadow");
});

// The real decider, when this checkout's Python can run it (skipped where python3 or the engine is missing).
const ROOT = resolve(import.meta.dirname, "..", "..", "..");
const py = process.env.GATE_TEST_PYTHON || "python3";
const can = spawnSync(py, ["-c", "import bashlex, sqlglot, celpy"], { encoding: "utf8" }).status === 0;

test("local: the real decider stops a write into the gate's own folder", { skip: !can && "python with the engine not found" }, async () => {
  const gh = home(null);
  const env = { ...process.env, SPLABS_GATE_HOME: gh, PYTHONPATH: [join(ROOT, "psa_sdk"), ROOT].join(delimiter) };
  const r = spawnSync(py, ["-c", "from splabs_gate import local as L; L.write_starter_tables(); L.write_config('enforce')"],
                      { env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  process.env.PYTHONPATH = env.PYTHONPATH;
  const g = createGate(resolveConfig({ local: true, python: py, gateHome: gh }));
  const out = await g.before({ toolName: "write", params: { path: join(gh, "config.toml"), content: "x" } }, ctx);
  assert.equal(out.block, true);
  assert.match(out.blockReason, /DENIED by the gate/);
  const ok = await g.before({ toolName: "exec", params: { command: "ls", workdir: ROOT } }, ctx);
  assert.equal(ok, undefined);
});
