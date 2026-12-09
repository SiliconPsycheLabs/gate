// Unit tests of the OpenClaw gate adapter: node --test test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { createGate, resolveConfig, DECIDE, RAN, RELEASE, denial } from "../gate.js";

function fake(answer) {
  const calls = [];
  const transport = async (path, body) => {
    calls.push({ path, body });
    if (typeof answer === "function") return answer(path, body);
    return answer;
  };
  return { calls, transport };
}

const base = { token: "k", table: "openclaw_starter" };
const ev = (over = {}) => ({ toolName: "exec", params: { command: "ls" }, toolCallId: "c1", ...over });
const ctx = { sessionKey: "agent:main:s1", agentId: "main" };

test("config: defaults, env fallback, bounds", () => {
  const c = resolveConfig({}, { GATE_TOKEN: "t", GATE_TABLE: "x", GATE_MODE: "ENFORCE" });
  assert.equal(c.url, "https://splabs.io");
  assert.equal(c.token, "t");
  assert.equal(c.table, "x");
  assert.equal(c.mode, "enforce");
  assert.equal(c.onDeny, "block");
  assert.equal(c.sendResults, false);
  assert.equal(resolveConfig({ mode: "loud" }).mode, "shadow");
  assert.equal(resolveConfig({ timeoutMs: 60000 }).timeoutMs, 14000);
  assert.equal(resolveConfig({ url: "https://h.example/" }).url, "https://h.example");
  assert.throws(() => resolveConfig({ principal: { tenant: 3 } }));
});

test("decide sends the tool, the session, the agent and the params under `arguments`", async () => {
  const f = fake({ status: 200, data: { passes: true, ref: "r1" } });
  const g = createGate(resolveConfig({ ...base, mode: "enforce" }), { transport: f.transport });
  const out = await g.before(ev(), ctx);
  assert.equal(out, undefined);
  assert.equal(f.calls[0].path, DECIDE);
  assert.deepEqual(f.calls[0].body, { table: "openclaw_starter", session: "agent:main:s1", agent: "main",
                                      tool: "exec", args: { arguments: { command: "ls" } } });
});

test("enforce: a call that does not pass is blocked with the rule's fixed reason", async () => {
  const f = fake({ status: 200, data: { passes: false, rule: "plugins", reason: "plugins are changed by the owner" } });
  const g = createGate(resolveConfig({ ...base, mode: "enforce" }), { transport: f.transport });
  const out = await g.before(ev({ toolName: "plugins" }), ctx);
  assert.deepEqual(out, { block: true, blockReason: `${denial("plugins", "plugins are changed by the owner")} [plugins command: ls]` });
});

test("enforce + ask: a call that does not pass becomes an approval request for the owner", async () => {
  const f = fake({ status: 200, data: { passes: false, rule: "r", reason: "no" } });
  const g = createGate(resolveConfig({ ...base, mode: "enforce", onDeny: "ask" }), { transport: f.transport });
  const out = await g.before(ev(), ctx);
  // the owner reads what is asked (the tool and its key argument) above the gate's reason
  assert.equal(out.requireApproval.description, `exec command: ls\n${denial("r", "no")}`);
  assert.deepEqual(out.requireApproval.allowedDecisions, ["allow-once", "deny"]);
  assert.equal(out.block, undefined);
});

test("shadow: nothing is blocked, the decision is still asked (it goes on the tape)", async () => {
  const f = fake({ status: 200, data: { passes: false, rule: "r", reason: "no" } });
  const g = createGate(resolveConfig({ ...base }), { transport: f.transport });
  assert.equal(await g.before(ev(), ctx), undefined);
  assert.equal(f.calls.length, 1);
});

test("fail closed in enforce: unreachable gate, HTTP error, malformed answer, transport crash", async () => {
  const cases = [
    () => { const e = new Error("no answer in time"); e.unreachable = true; throw e; },
    () => ({ status: 500, data: { detail: "boom" } }),
    () => ({ status: 200, data: { ok: true } }),
    () => ({ status: 200, data: "passes" }),
  ];
  for (const answer of cases) {
    const g = createGate(resolveConfig({ ...base, mode: "enforce" }), { transport: fake(answer).transport });
    const out = await g.before(ev(), ctx);
    assert.equal(out.block, true, String(answer));
    assert.match(out.blockReason, /DENIED by the gate/);
  }
  // shadow lets the same failures through
  const g = createGate(resolveConfig({ ...base }), { transport: fake(cases[0]).transport });
  assert.equal(await g.before(ev(), ctx), undefined);
});

test("no key or no table: enforce blocks every call, shadow lets it run; nothing is sent", async () => {
  const f = fake({ status: 200, data: { passes: true } });
  const ge = createGate(resolveConfig({ mode: "enforce" }), { transport: f.transport });
  assert.equal((await ge.before(ev(), ctx)).block, true);
  const gs = createGate(resolveConfig({}), { transport: f.transport });
  assert.equal(await gs.before(ev(), ctx), undefined);
  assert.equal(f.calls.length, 0);
});

test("no principal is sent: version 4 reads who acts from the company's side; the model's is dropped", async () => {
  const f = fake({ status: 200, data: { passes: true } });
  const warned = [];
  const logger = { warn: (m) => warned.push(m), info() {}, debug() {} };
  const g = createGate(resolveConfig({ ...base, principal: { tenant: "acme" } }), { transport: f.transport, logger });
  await g.before(ev({ params: { command: "ls", _principal: { tenant: "evil" } } }), ctx);
  assert.deepEqual(f.calls[0].body.args, { arguments: { command: "ls" } });
  assert.ok(warned.some((m) => m.includes("not sent")));
});

test("after: ran for a passed call, release for one that ended in error, nothing for an unknown call", async () => {
  const f = fake((path) => (path === DECIDE ? { status: 200, data: { passes: true, ref: "r9" } } : { status: 200, data: {} }));
  const g = createGate(resolveConfig({ ...base, mode: "enforce" }), { transport: f.transport });
  await g.before(ev({ toolCallId: "a" }), ctx);
  await g.after({ toolName: "exec", params: {}, toolCallId: "a", result: "secret output" }, ctx);
  assert.deepEqual(f.calls[1], { path: RAN, body: { session: "agent:main:s1", ref: "r9" } });   // no result by default
  await g.before(ev({ toolCallId: "b" }), ctx);
  await g.after({ toolName: "exec", params: {}, toolCallId: "b", error: "exit 1" }, ctx);
  assert.equal(f.calls[3].path, RELEASE);
  await g.after({ toolName: "exec", params: {}, toolCallId: "zzz" }, ctx);
  assert.equal(f.calls.length, 4);
  assert.equal(g._refs.size, 0);
});

test("after: the result is sent only when the owner turns sendResults on, cut to 4000 characters", async () => {
  const f = fake((path) => (path === DECIDE ? { status: 200, data: { passes: true, ref: "r1" } } : { status: 200, data: {} }));
  const g = createGate(resolveConfig({ ...base, sendResults: true }), { transport: f.transport });
  await g.before(ev(), ctx);
  await g.after({ toolName: "exec", params: {}, toolCallId: "c1", result: "x".repeat(5000) }, ctx);
  assert.equal(f.calls[1].body.result.length, 4000);
});

test("after never throws, even when the gate is down", async () => {
  let n = 0;
  const g = createGate(resolveConfig({ ...base }), { transport: async () => {
    if (n++ === 0) return { status: 200, data: { passes: true, ref: "r" } };
    throw new Error("down");
  } });
  await g.before(ev(), ctx);
  await g.after({ toolName: "exec", params: {}, toolCallId: "c1" }, ctx);
});

test("the default transport talks HTTP: Bearer key, JSON body, the manager path", async () => {
  const { createServer } = await import("node:http");
  const seen = [];
  const srv = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      seen.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(b) });
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ passes: false, rule: "message", reason: "not to this recipient" }));
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${srv.address().port}`;
  try {
    const g = createGate(resolveConfig({ ...base, url, mode: "enforce" }));
    const out = await g.before(ev({ toolName: "message", params: { action: "send", to: "x" } }), ctx);
    assert.equal(out.blockReason, `${denial("message", "not to this recipient")} [message action: send]`);
    assert.equal(seen[0].url, DECIDE);
    assert.equal(seen[0].auth, "Bearer k");
    assert.equal(seen[0].body.tool, "message");
  } finally {
    srv.close();
  }
});
