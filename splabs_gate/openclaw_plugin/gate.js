// The gate in front of an OpenClaw agent: every tool call goes to the gate's action manager before it runs.
//
// Software only, no rule: the rules are the table named in the configuration, kept on the gate. Each call is sent as
// it is, `{"arguments": <the tool's params>}` under the door named like the tool, so the table decides what to read.
//
//   POST /api/gate/table/v1/manager/decide   before the call: passes, or not with the rule's fixed reason
//   POST /api/gate/table/v1/manager/ran      after a passed call ran
//   POST /api/gate/table/v1/manager/release  after a passed call ended in error (it did not take effect)
//
// Modes: "shadow" records every decision on the gate's tape and never blocks; "enforce" blocks what does not pass.
// In "enforce" a call is never run without an answer: an unreachable gate, a timeout, a missing key or table, an
// answer that is not a decision all block it. Standard library only (global fetch, Node 18+).
//
// Local mode (`local: true`, written by `splabs-gate init`): no server and no key. Each call is decided on this
// machine by `python -m splabs_gate.local hook --agent openclaw`, with the tables and the mode in ~/.splabs-gate; the
// plugin passes the call on stdin and turns the answer into `block` (deny) or `requireApproval` (ask). If that command
// cannot run, the call is blocked when ~/.splabs-gate/config.toml says enforce or decide, and runs in shadow.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const DECIDE = "/api/gate/table/v1/manager/decide";
export const RAN = "/api/gate/table/v1/manager/ran";
export const RELEASE = "/api/gate/table/v1/manager/release";
export const PRINCIPAL = "_principal";
export const LOCAL_ARGS = ["-m", "splabs_gate.local", "hook", "--agent", "openclaw"];
const REFS_KEPT = 1000;          // passed calls waiting for their after-hook; the oldest is dropped past this
const RESULT_MAX = 4000;         // the manager keeps at most this much of a result

const MODES = new Set(["shadow", "enforce"]);
const ON_DENY = new Set(["block", "ask"]);

/** The settings: the plugin's own config first, then the environment. */
export function resolveConfig(cfg = {}, env = {}) {
  const c = cfg && typeof cfg === "object" ? cfg : {};
  const mode = String(c.mode ?? env.GATE_MODE ?? "shadow").trim().toLowerCase();
  const onDeny = String(c.onDeny ?? env.GATE_ON_DENY ?? "block").trim().toLowerCase();
  let principal = c.principal ?? (env.GATE_PRINCIPAL ? JSON.parse(env.GATE_PRINCIPAL) : undefined);
  if (principal !== undefined) {
    const ok = principal && typeof principal === "object" && !Array.isArray(principal) &&
      Object.keys(principal).length > 0 &&
      Object.entries(principal).every(([k, v]) => typeof k === "string" && typeof v === "string" && v.length > 0);
    if (!ok) throw new Error('the principal is an object of texts: {"tenant": "acme", "credential": "crm-ro"}');
    principal = { ...principal };
  }
  const timeoutMs = Number(c.timeoutMs ?? env.GATE_TIMEOUT_MS ?? 10000);
  return {
    url: String(c.url ?? env.GATE_URL ?? "https://splabs.io").replace(/\/+$/, ""),
    token: String(c.token ?? env.GATE_TOKEN ?? ""),
    table: String(c.table ?? env.GATE_TABLE ?? ""),
    agent: String(c.agent ?? env.GATE_AGENT ?? ""),
    mode: MODES.has(mode) ? mode : "shadow",
    onDeny: ON_DENY.has(onDeny) ? onDeny : "block",
    principal,
    // under OpenClaw's own 15 s budget for before_tool_call, so the plugin answers before the host gives up
    timeoutMs: Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.min(timeoutMs, 14000) : 10000,
    sendResults: c.sendResults === true,
    local: c.local === true || env.GATE_LOCAL === "1",
    python: String(c.python ?? env.GATE_PYTHON ?? "python3"),
    gateHome: String(c.gateHome ?? env.SPLABS_GATE_HOME ?? join(homedir(), ".splabs-gate")),
  };
}

/** The mode written in ~/.splabs-gate/config.toml, read only when the local decider cannot run. */
export function localMode(gateHome) {
  try {
    const m = /^mode\s*=\s*"(\w+)"/m.exec(readFileSync(join(gateHome, "config.toml"), "utf8"));
    return m ? m[1] : "shadow";
  } catch {
    return "shadow";
  }
}

function defaultRunLocal(cfg) {
  return (input, signal) => new Promise((resolve, reject) => {
    const child = spawn(cfg.python, LOCAL_ARGS, { signal, env: { ...process.env, SPLABS_GATE_HOME: cfg.gateHome } });
    let out = "", err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", reject);
    child.on("close", (code) => (code === 0 ? resolve(out) : reject(new Error(`exit ${code}: ${err.slice(0, 200)}`))));
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(input));
  });
}

/** What the agent reads when its call does not pass. */
export function denial(rule, reason) {
  return `DENIED by the gate (rule ${rule || "?"}): ${reason || "the action does not pass"}`;
}

function defaultTransport(cfg) {
  return async (path, body, signal) => {
    let res;
    try {
      res = await fetch(cfg.url + path, {
        method: "POST",
        headers: { Authorization: `Bearer ${cfg.token}`, "Content-Type": "application/json",
                   "User-Agent": "splabs-openclaw-gate" },
        body: JSON.stringify(body),
        signal,
      });
    } catch (e) {
      const err = new Error(e?.name === "TimeoutError" || e?.name === "AbortError" ? "no answer in time" : String(e?.message ?? e));
      err.unreachable = true;
      throw err;
    }
    const text = await res.text();
    let data = text;
    try { data = text ? JSON.parse(text) : null; } catch { /* kept as text */ }
    return { status: res.status, data };
  };
}

function signalFor(ms, outer) {
  const t = AbortSignal.timeout(ms);
  return outer && typeof AbortSignal.any === "function" ? AbortSignal.any([t, outer]) : t;
}

/**
 * The gate for one OpenClaw process. `before(event, ctx)` and `after(event, ctx)` are the two hook handlers.
 * `transport(path, body, signal) -> {status, data}` replaces the network in tests.
 */
export function createGate(cfg, { transport, runLocal, logger } = {}) {
  const send = transport ?? defaultTransport(cfg);
  const local = runLocal ?? defaultRunLocal(cfg);
  const log = logger ?? { warn() {}, info() {}, debug() {} };
  const refs = new Map();          // toolCallId -> {session, ref}
  let warned = false;

  const sessionOf = (event, ctx) => String(ctx?.sessionKey || ctx?.sessionId || ctx?.runId || event?.runId || "openclaw");
  const agentOf = (ctx) => String(cfg.agent || ctx?.agentId || "openclaw");

  function argsOf(event) {
    const params = event?.params && typeof event.params === "object" ? event.params : {};
    // the principal is set by the owner's configuration, never by the model: one the model wrote is dropped
    const { [PRINCIPAL]: _dropped, ...clean } = params;
    const args = { arguments: clean };
    if (cfg.principal) args[PRINCIPAL] = { ...cfg.principal };
    return args;
  }

  function refuse(reason, rule, event) {
    if (cfg.mode !== "enforce") return undefined;
    if (cfg.onDeny === "ask") {
      return {
        requireApproval: {
          title: `The gate did not pass ${event?.toolName ?? "this action"}`,
          description: denial(rule, reason),
          severity: "warning",
          timeoutMs: 120000,
          allowedDecisions: ["allow-once", "deny"],
        },
      };
    }
    return { block: true, blockReason: denial(rule, reason) };
  }

  async function decide(event, ctx) {
    if (!cfg.token || !cfg.table) {
      if (!warned) {
        log.warn("splabs-gate: no key or no table configured; " +
          (cfg.mode === "enforce" ? "every tool call is blocked" : "nothing is checked"));
        warned = true;
      }
      return { passes: false, rule: "config", reason: "the gate has no key or no rules table configured, so the action was not checked" };
    }
    const body = { table: cfg.table, session: sessionOf(event, ctx), agent: agentOf(ctx),
                   tool: String(event?.toolName ?? ""), args: argsOf(event) };
    let r;
    try {
      r = await send(DECIDE, body, signalFor(cfg.timeoutMs, ctx?.abortSignal));
    } catch (e) {
      return { passes: false, rule: "unreachable", reason: `the gate could not be reached (${e?.message ?? e}), so the action was not checked` };
    }
    const d = r?.data;
    if (r?.status !== 200 || !d || typeof d !== "object" || Array.isArray(d) || typeof d.passes !== "boolean") {
      const detail = d && typeof d === "object" ? d.detail ?? JSON.stringify(d) : d;
      return { passes: false, rule: "request", reason: `the gate refused the request (HTTP ${r?.status}): ${String(detail ?? "").slice(0, 300)}` };
    }
    return { passes: d.passes, rule: String(d.rule ?? ""), reason: String(d.reason ?? ""), ref: d.ref ? String(d.ref) : "",
             session: body.session };
  }

  /** Local mode: the call decided on this machine by splabs_gate.local; its answer turned into OpenClaw's. */
  async function beforeLocal(event, ctx) {
    const { arguments: params } = argsOf(event);
    const input = { hook_event_name: "PreToolUse", session_id: sessionOf(event, ctx), tool_name: String(event?.toolName ?? ""),
                    tool_input: params, cwd: String(params.workdir || process.cwd()) };
    let out;
    try {
      out = await local(input, signalFor(cfg.timeoutMs, ctx?.abortSignal));
    } catch (e) {
      const mode = localMode(cfg.gateHome);
      log.warn?.(`splabs-gate: the local gate could not run (${e?.message ?? e}); mode ${mode}`);
      if (mode === "shadow") return undefined;
      return { block: true, blockReason: `DENIED: the gate could not check this action (${e?.message ?? e}). The person ` +
                                         "can switch the gate to shadow mode in their own terminal: splabs-gate mode shadow" };
    }
    if (!String(out ?? "").trim()) return undefined;
    let h;
    try {
      h = JSON.parse(out)?.hookSpecificOutput ?? {};
    } catch {
      return localMode(cfg.gateHome) === "shadow" ? undefined
        : { block: true, blockReason: "DENIED: the gate's answer could not be read, so the action was not checked" };
    }
    const reason = String(h.permissionDecisionReason ?? "");
    if (h.permissionDecision === "deny") return { block: true, blockReason: reason };
    if (h.permissionDecision === "ask") {
      return { requireApproval: { title: `The gate asks a person before ${event?.toolName ?? "this action"}`,
                                  description: reason, severity: "warning", timeoutMs: 120000,
                                  allowedDecisions: ["allow-once", "deny"] } };
    }
    return undefined;
  }

  async function before(event, ctx) {
    if (cfg.local) return beforeLocal(event, ctx);
    let d;
    try {
      d = await decide(event, ctx);
    } catch (e) {        // never an exception into the host: in enforce the call is blocked, in shadow it runs
      d = { passes: false, rule: "plugin", reason: `the gate plugin failed (${e?.message ?? e}), so the action was not checked` };
    }
    log.debug?.(`splabs-gate: ${event?.toolName} ${d.passes ? "passes" : "does not pass"} ${d.rule || ""}`);
    if (d.passes) {
      if (d.ref && event?.toolCallId) {
        refs.set(String(event.toolCallId), { session: d.session, ref: d.ref });
        while (refs.size > REFS_KEPT) refs.delete(refs.keys().next().value);
      }
      return undefined;
    }
    return refuse(d.reason, d.rule, event);
  }

  async function after(event, _ctx) {
    const id = event?.toolCallId ? String(event.toolCallId) : "";
    const held = id ? refs.get(id) : undefined;
    if (!held) return;
    refs.delete(id);
    const failed = typeof event.error === "string" && event.error.length > 0;
    const body = { session: held.session, ref: held.ref };
    if (!failed && cfg.sendResults && event.result !== undefined) {
      const text = typeof event.result === "string" ? event.result : JSON.stringify(event.result);
      if (typeof text === "string") body.result = text.slice(0, RESULT_MAX);
    }
    try {      // best effort: the decision is already on the tape
      await send(failed ? RELEASE : RAN, body, signalFor(cfg.timeoutMs));
    } catch (e) {
      log.debug?.(`splabs-gate: ${failed ? "release" : "ran"} not sent (${e?.message ?? e})`);
    }
  }

  return { before, after, decide, _refs: refs };
}
