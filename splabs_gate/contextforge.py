"""The gate in front of the tools of an IBM ContextForge MCP Gateway (a native plugin).

ContextForge runs plugins around every tool call. This module is such a plugin: `tool_pre_invoke` sends the tool and its
arguments to the gate's action manager (`Gate.decide`) before the tool runs; a call that does not pass gets a violation
carrying the table's fixed reason and never reaches the MCP server. `tool_post_invoke` tells the gate that the call ran
(`Gate.ran`) or, when the tool answered with an error, gives it back (`Gate.release`). Framework:
https://ibm.github.io/mcp-context-forge/using/plugins/

    pip install mcp-contextforge-gateway      # the gateway; the plugin framework (`cpex`) comes with it

Why a native plugin and not an external one: the plugin does one deterministic check and one HTTPS call to the gate; an
external plugin would add a second process and a second network hop to every tool call for no benefit, and the framework
hands a native plugin the per-request state it needs to carry the gate's answer from the pre hook to the post hook (an
external plugin would have to rebuild that across a process boundary). The cost: the gateway's Python environment must be
able to import `splabs_gate` (put the SDK directory on `PYTHONPATH`).

Configuration, in the gateway's plugin file (`PLUGINS_ENABLED=true`, `PLUGINS_CONFIG_FILE=plugins/config.yaml`):

    plugins:
      - name: "SplabsGate"
        kind: "splabs_gate.contextforge.SplabsGatePlugin"
        hooks: ["tool_pre_invoke", "tool_post_invoke"]
        mode: "sequential"          # blocks on a violation (the older name for it is "enforce")
        on_error: "fail"            # a plugin error stops the call too (the default)
        priority: 10                # lower runs first: the gate sees the call before any plugin that rewrites it
        config:
          table: "customer_mail"                 # the rules table (or GATE_TABLE)
          url: "https://splabs.io"               # or GATE_URL
          token_env: "GATE_TOKEN"                # name of the variable that holds the account key (never the key itself)
          agent: "contextforge"                  # name on the tape
          deadline_ms: 5000                      # the longest a decision may take before the call is refused
          session_prefix: "contextforge:"        # prefix of the session name
          strip_prefixes: ["mailserver-"]        # gateway-prefixed tool names: what to cut to get the table's name
          tool_names: {"mailserver-send-email": "send_email"}    # exact map, wins over strip_prefixes

What goes to the gate: the tool name (as the table knows it, see below), the arguments, the session and the agent name.
The user's message, the model's text and the request headers (the bearer token included) are never sent and never read
for a decision. Tool output is not sent either.

Tool names. ContextForge names a tool `<gateway-slug><separator><tool>` (separator `-` by default) and the hook gets that
full name. `tool_names` maps a full name to the table's; else the first matching entry of `strip_prefixes` is cut off;
else the name goes as it is. Doors of the table are named after the tool itself (`send_email`).

Session. The hook gets no conversation object, only a per-request correlation id, so the key is, in this order: the
MCP session id the client sent (`Mcp-Session-Id`, found in the headers the hook receives, also as `X-Mcp-Session-Id`);
else the authenticated user with the server id (`<user>@<server>`: stable across a user's calls through one virtual
server); else the request id (one session per call). The name is `session_prefix` followed by that key.

Failing closed: a call is refused when the gate cannot be reached, does not answer inside `deadline_ms` (a decision that
passes late is given back with `release`), the table or key is missing, or the call cannot be read as an action; and an
error inside the hook is a refusal too. With `mode: sequential` and `on_error: fail` a plugin that crashes or times out in
the framework stops the call as well. Standard library plus the framework's own `cpex` package.
"""
from __future__ import annotations

import asyncio
import os
from typing import Any, Optional

from cpex.framework import (Plugin, PluginContext, PluginViolation, ToolPostInvokePayload, ToolPostInvokeResult,
                            ToolPreInvokePayload, ToolPreInvokeResult)

from .client import Decision, Gate

STATE_KEY = "splabs_gate"
DEADLINE_MS = 5000

CODE_DENIED, CODE_UNREACHABLE, CODE_CONFIG, CODE_UNREADABLE, CODE_ERROR = (
    "SPLABS_GATE_DENIED", "SPLABS_GATE_UNREACHABLE", "SPLABS_GATE_CONFIG", "SPLABS_GATE_UNREADABLE", "SPLABS_GATE_ERROR")


def _headers_of(payload: Any) -> dict:
    h = getattr(payload, "headers", None)
    h = getattr(h, "root", h)
    return h if isinstance(h, dict) else {}


def _header(headers: dict, *names: str) -> str:
    low = {k.lower(): v for k, v in headers.items() if isinstance(k, str) and isinstance(v, str)}
    for n in names:
        if low.get(n.lower()):
            return low[n.lower()]
    return ""


def _is_error(result: Any) -> bool:
    if isinstance(result, dict):
        return bool(result.get("isError") or result.get("is_error"))
    return bool(getattr(result, "is_error", False) or getattr(result, "isError", False))


class SplabsGatePlugin(Plugin):
    """Decide every tool call with the gate; confirm it afterwards."""

    def __init__(self, config, *a, gate_factory=None, **kw):
        super().__init__(config, *a, **kw)
        c = dict(getattr(config, "config", None) or {})
        self.table = c.get("table") or os.environ.get("GATE_TABLE", "")
        self.url = c.get("url") or os.environ.get("GATE_URL", "https://splabs.io")
        self.token_env = c.get("token_env") or "GATE_TOKEN"
        self.agent = c.get("agent") or "contextforge"
        self.prefix = c.get("session_prefix", "contextforge:")
        self.strip = [p for p in (c.get("strip_prefixes") or []) if isinstance(p, str) and p]
        self.names = {k: v for k, v in (c.get("tool_names") or {}).items() if isinstance(k, str) and isinstance(v, str) and v}
        try:
            self.deadline = max(0.2, int(c.get("deadline_ms", DEADLINE_MS)) / 1000.0)
        except (TypeError, ValueError):
            self.deadline = DEADLINE_MS / 1000.0
        self._gate_factory = gate_factory

    # ---- what the gate is given ---------------------------------------------------------------------------------
    def tool_of(self, name: str) -> str:
        if name in self.names:
            return self.names[name]
        for p in self.strip:
            if name.startswith(p) and len(name) > len(p):
                return name[len(p):]
        return name

    def session_of(self, payload: Any, context: PluginContext) -> str:
        g = context.global_context
        key = _header(_headers_of(payload), "Mcp-Session-Id", "X-Mcp-Session-Id")
        if not key and g.user:
            user = g.user if isinstance(g.user, str) else str(g.user.get("email") or g.user.get("id") or "")
            key = f"{user}@{g.server_id or 'server'}" if user else ""
        return (self.prefix + (key or g.request_id))[:200]

    def _gate(self, session: str) -> Optional[Gate]:
        token = os.environ.get(self.token_env, "")
        if not self.table or not token:
            return None
        if self._gate_factory:
            return self._gate_factory(session=session, table=self.table, agent=self.agent)
        return Gate(table=self.table, session=session, agent=self.agent, url=self.url, token=token, timeout=self.deadline)

    @staticmethod
    def _deny(d: Decision, code: str = CODE_DENIED) -> ToolPreInvokeResult:
        return ToolPreInvokeResult(continue_processing=False, violation=PluginViolation(
            reason=d.reason, description=d.message(), code=code, details={"rule": d.rule}))

    # ---- hooks --------------------------------------------------------------------------------------------------
    async def tool_pre_invoke(self, payload: ToolPreInvokePayload, context: PluginContext) -> ToolPreInvokeResult:
        try:
            name, args = payload.name, payload.args
            if not isinstance(name, str) or not name or not (args is None or isinstance(args, dict)):
                return self._deny(Decision(False, "the call could not be read as an action (no tool name, or arguments that are not an object)",
                                           "unreadable"), CODE_UNREADABLE)
            session = self.session_of(payload, context)
            gate = self._gate(session)
            if gate is None:
                return self._deny(Decision(False, "the gate is not configured for this plugin (table and account key), so the action was not checked",
                                           "config"), CODE_CONFIG)
            d = await self._decide(gate, self.tool_of(name), args or {})
            if not d.passes:
                return self._deny(d, CODE_UNREACHABLE if d.rule in ("unreachable", "deadline") else CODE_DENIED)
            context.state[STATE_KEY] = {"ref": d.ref, "session": session}
            return ToolPreInvokeResult(continue_processing=True)
        except Exception as e:  # noqa: BLE001  fail closed
            return self._deny(Decision(False, f"the plugin failed ({type(e).__name__}), so the action was not checked", "plugin"), CODE_ERROR)

    async def _decide(self, gate: Gate, tool: str, args: dict) -> Decision:
        task = asyncio.ensure_future(asyncio.to_thread(gate.decide, tool, args))
        try:
            return await asyncio.wait_for(asyncio.shield(task), timeout=self.deadline)
        except asyncio.TimeoutError:
            def late(t: "asyncio.Future") -> None:           # it passed after the call was refused: give it back
                if not t.cancelled() and t.exception() is None:
                    gate.release(t.result())
            task.add_done_callback(late)
            return Decision(False, f"the gate did not answer within {int(self.deadline * 1000)} ms, so the action was not checked", "deadline")
        except Exception as e:  # noqa: BLE001
            return Decision(False, f"the gate could not be asked ({type(e).__name__}), so the action was not checked", "unreachable")

    async def tool_post_invoke(self, payload: ToolPostInvokePayload, context: PluginContext) -> ToolPostInvokeResult:
        mine = context.state.pop(STATE_KEY, None)
        if isinstance(mine, dict) and mine.get("ref"):
            try:
                gate = self._gate(mine["session"])
                if gate is not None:
                    d = Decision(True, ref=mine["ref"])
                    await asyncio.wait_for(asyncio.to_thread(gate.release if _is_error(payload.result) else gate.ran, d),
                                           timeout=self.deadline)
            except Exception:  # noqa: BLE001  best effort: the decision is already on the tape; the tool's answer is never lost
                pass
        return ToolPostInvokeResult(continue_processing=True)
