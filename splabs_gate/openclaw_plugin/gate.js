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
// The folder the call is decided in (the table's `$PROJECT`) is the agent's workspace from the owner's OpenClaw
// configuration, never a field of the call: a model that adds `"workdir": "~"` to a `write` must not move the project
// folder to the home folder. When the workspace cannot be told, the call is blocked (enforce, decide) or not checked.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";

export const DECIDE = "/api/gate/table/v1/manager/decide";
export const RAN = "/api/gate/table/v1/manager/ran";
export const RELEASE = "/api/gate/table/v1/manager/release";
export const PRINCIPAL = "_principal";   // engine 2.13.0's field for who acts; version 4 drops it, so it is never sent
export const PRINCIPAL_NOT_SENT = "the principal setting is not sent: on gate version 4 who acts is the company's " +
  "word, given by its connector (actor) or by the company's side on /manager/action, never by an agent's key";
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

/** What the agent reads when its call does not pass. A reason that already ends with the rule's name loses it, so
 * the name is printed once. */
export function denial(rule, reason) {
  let why = String(reason || "the action does not pass");
  const tail = ` (${rule})`;
  if (rule && why.endsWith(tail)) why = why.slice(0, -tail.length);
  return `DENIED by the gate (rule ${rule || "?"}): ${why}`;
}

// The argument a person reads to know what is asked: the first of these the call carries.
export const KEY_FIELDS = ["command", "path", "file_path", "url", "targetUrl", "query", "action", "name"];
const KEY_MAX = 300;

/** `exec: rm -rf build (workdir /w)`: the tool and its key argument, for an approval or a refusal. */
export function keyArgument(toolName, params) {
  const p = params && typeof params === "object" ? params : {};
  const cut = (v) => (v.length > KEY_MAX ? `${v.slice(0, KEY_MAX)}...` : v);
  const k = KEY_FIELDS.find((f) => typeof p[f] === "string" && p[f].trim());
  let out = String(toolName || "the tool");
  if (k) out += ` ${k}: ${cut(p[k])}`;
  if (typeof p.workdir === "string" && p.workdir.trim()) out += ` (workdir ${cut(p.workdir)})`;
  return out;
}

/** A failure of the local decider or of the network, in words: a timeout says so, not "The operation was aborted". */
export function failureText(e, timeoutMs, outer) {
  if (outer?.aborted) return "the tool call was cancelled before the gate answered";
  const name = e?.name ?? "";
  const msg = String(e?.message ?? e ?? "");
  if (name === "TimeoutError" || name === "AbortError" || /operation was aborted/i.test(msg)) {
    return `no answer in time (${timeoutMs} ms)`;
  }
  return msg;
}

function expandHome(p, env) {
  if (p === "~") return env.HOME || homedir();
  if (p.startsWith("~/")) return join(env.HOME || homedir(), p.slice(2));
  return p;
}

/**
 * The agent's workspace, from the owner's OpenClaw configuration (`api.config`), resolved when the plugin registers:
 * OpenClaw's own resolver when the host offers it (`api.runtime.agent.resolveAgentWorkspaceDir`), else
 * `agents.entries[<agent>].workspace` (or the `agents.list` entry), else `agents.defaults.workspace`. Returns
 * `(ctx) => absolute folder | undefined`; the tool-hook context names the agent (`agentId`, or the `agent:<id>:` of
 * its session key) and never the folder, and no field of the call is read.
 */
export function workspaceResolver(api, env = process.env) {
  const config = api?.config && typeof api.config === "object" ? api.config : {};
  const hostResolve = api?.runtime?.agent?.resolveAgentWorkspaceDir;
  const seen = new Map();
  const agentOf = (ctx) => {
    if (typeof ctx?.agentId === "string" && ctx.agentId.trim()) return ctx.agentId.trim();
    const m = /^agent:([^:]+):/.exec(String(ctx?.sessionKey ?? ""));
    return m ? m[1] : "";
  };
  const find = (id) => {
    const agents = config.agents && typeof config.agents === "object" ? config.agents : {};
    let dir;
    if (id && typeof hostResolve === "function") {
      try { dir = hostResolve(config, id, env); } catch { dir = undefined; }
    }
    if (typeof dir !== "string" || !dir.trim()) {
      const entry = id ? (agents.entries?.[id] ??
        (Array.isArray(agents.list) ? agents.list.find((a) => a && a.id === id) : undefined)) : undefined;
      dir = entry?.workspace ?? agents.defaults?.workspace;
    }
    if (typeof dir !== "string" || !dir.trim()) return undefined;
    dir = expandHome(dir.trim(), env);
    return isAbsolute(dir) ? resolve(dir) : undefined;
  };
  return (ctx) => {
    const id = agentOf(ctx);
    if (!seen.has(id)) seen.set(id, find(id));
    return seen.get(id);
  };
}

function defaultTransport(cfg) {
  return async (path, body, signal) => {
    let res;
    try {
      res = await fetch(cfg.url + path, {
        method: "POST",
        headers: { Authorization: `Bearer ${cfg.token}`, "Content-Type": "application/json",
                   "User-Agent": "splabs-gate-openclaw" },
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
export function createGate(cfg, { transport, runLocal, logger, workspace } = {}) {
  const send = transport ?? defaultTransport(cfg);
  const local = runLocal ?? defaultRunLocal(cfg);
  const log = logger ?? { warn() {}, info() {}, debug() {} };
  const workspaceOf = typeof workspace === "function" ? workspace : () => undefined;
  const refs = new Map();          // toolCallId -> {session, ref}
  let warned = false;
  // gate version 4 drops every argument whose name starts with `_` and reads who acts only from the company's side
  // (its connector, or the sender on /manager/action); an agent's key cannot state it, so the setting is not sent
  if (cfg.principal) log.warn(`[splabs-gate] ${PRINCIPAL_NOT_SENT}`);

  const sessionOf = (event, ctx) => String(ctx?.sessionKey || ctx?.sessionId || ctx?.runId || event?.runId || "openclaw");
  const agentOf = (ctx) => String(cfg.agent || ctx?.agentId || "openclaw");

  function argsOf(event) {
    const params = event?.params && typeof event.params === "object" ? event.params : {};
    // who acts is never the model's word: a `_principal` the model wrote is dropped, and none is sent
    const { [PRINCIPAL]: _dropped, ...clean } = params;
    return { arguments: clean };
  }

  function refuse(reason, rule, event) {
    if (cfg.mode !== "enforce") return undefined;
    const what = keyArgument(event?.toolName, argsOf(event).arguments);
    if (cfg.onDeny === "ask") {
      return {
        requireApproval: {
          title: `The gate did not pass ${event?.toolName ?? "this action"}`,
          description: `${what}\n${denial(rule, reason)}`,
          severity: "warning",
          timeoutMs: 120000,
          allowedDecisions: ["allow-once", "deny"],
        },
      };
    }
    return { block: true, blockReason: `${denial(rule, reason)} [${what}]` };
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
      return { passes: false, rule: "unreachable", reason: `the gate could not be reached (${failureText(e, cfg.timeoutMs, ctx?.abortSignal)}), so the action was not checked` };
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
    // the project folder is the owner's configuration, never `workdir` or any other field the model writes
    const cwd = workspaceOf(ctx);
    if (!cwd) {
      const mode = localMode(cfg.gateHome);
      log.warn?.(`splabs-gate: the agent's workspace is not in the OpenClaw configuration; mode ${mode}`);
      if (mode === "shadow") return undefined;
      return { block: true, blockReason: "DENIED: the gate could not tell the agent's workspace from the OpenClaw " +
                                         "configuration (agents.defaults.workspace), so the action was not checked" };
    }
    const input = { hook_event_name: "PreToolUse", session_id: sessionOf(event, ctx), tool_name: String(event?.toolName ?? ""),
                    tool_input: params, cwd };
    let out;
    try {
      out = await local(input, signalFor(cfg.timeoutMs, ctx?.abortSignal));
    } catch (e) {
      const mode = localMode(cfg.gateHome);
      const why = failureText(e, cfg.timeoutMs, ctx?.abortSignal);
      log.warn?.(`splabs-gate: the local gate could not run (${why}); mode ${mode}`);
      if (mode === "shadow") return undefined;
      return { block: true, blockReason: `DENIED: the gate could not check this action (${why}). The person ` +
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
                                  description: `${keyArgument(event?.toolName, params)}\n${reason}`,
                                  severity: "warning", timeoutMs: 120000,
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
