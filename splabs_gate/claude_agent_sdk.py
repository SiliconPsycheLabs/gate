"""The Claude Agent SDK (`claude-agent-sdk`): every tool call of the agent, and of its subagents, is decided by the gate
before it runs.

    from claude_agent_sdk import ClaudeAgentOptions, query
    from splabs_gate import Gate
    from splabs_gate.claude_agent_sdk import gate_hooks

    options = ClaudeAgentOptions(hooks=gate_hooks(Gate(table="coding_agent", agent="release-bot")))
    async for message in query(prompt="...", options=options):
        ...

The Agent SDK is Claude Code as a library: its built-in tools (Bash, Read, Write, Edit, Glob, Grep, WebFetch, ...),
MCP tools and the tools of its subagents all pass through one `PreToolUse` hook, which runs before the SDK's own
permission rules and modes. `gate_hooks` returns the `hooks` option with three callbacks, run in the agent's own
process (no command is started per call):

- `PreToolUse`: the call is sent to the gate under the same doors as the Claude Code hook (`splabs_gate.hooks`:
  `Bash` `{"command"}`, file tools `{"path"}`, every other tool `{"arguments": <its input>}`), so one table serves
  both. A call that does not pass is denied, and the model reads the gate's reason with its `[gate ref ...]`. A call
  that passes gets no answer from the gate: it goes on to the SDK's own permission rules, modes and `can_use_tool`,
  which still apply. A gate is a check, not an approval.
- `PostToolUse`: the gate is told the call ran (`ran`, with the tool's output when it is text or JSON).
- `PostToolUseFailure`: the gate is told the call did not run (`release`).

Fail closed, as `Gate(fail_closed=True)`: a gate that cannot be reached, a callback that fails and a callback that
does not answer in time (`timeout`, seconds) all deny the call. The SDK lets a failing `PreToolUse` callback through
unless the matcher says `on_failure="block"`; it is set whenever the installed SDK has it (Python Agent SDK 0.2.177
or later), and the callback also catches its own errors and denies.

`mode="shadow"` records every decision and lets every call run: the model reads nothing, and the application gets a
`systemMessage` for each call that would not have passed. Use it to write a table on real traffic, then switch to
`"enforce"` (the default).

Subagents: their calls carry `agent_type` and are decided under `subagents[agent_type]` when given (a `Gate` with
the subagent's own table: one table per agent), else under the main gate with the agent's name `<agent>/<agent_type>`
on the tape.

Put no other `PreToolUse` hook beside this one that returns `updatedInput`: the gate decides the call as the model
asked it, and a hook that rewrites the input afterwards would run a call the gate never saw. This module never
changes an input. Imports nothing from `claude_agent_sdk` until `gate_hooks` is called.
"""
from __future__ import annotations

import asyncio
import copy
import dataclasses
from typing import Any, Mapping, Optional

from .client import Decision, Gate
from .guard import result_text
from .hooks import door_args

MODES = ("enforce", "shadow")


class GateHooks:
    """The three callbacks and what they share: which decision belongs to which pending call (by `tool_use_id`)."""

    def __init__(self, gate: Gate, mode: str = "enforce", subagents: Optional[Mapping[str, Gate]] = None):
        if mode not in MODES:
            raise ValueError(f"mode is one of {MODES}")
        self.gate, self.mode, self.subagents = gate, mode, dict(subagents or {})
        self._named: dict[str, Gate] = {}
        self._pending: dict[str, tuple[Gate, Decision]] = {}

    def gate_for(self, ev: Mapping[str, Any]) -> Gate:
        """The gate of the agent that made the call: the main agent's, a subagent's own, or the main one under the
        subagent's name."""
        kind = str(ev.get("agent_type") or "")
        if not kind:
            return self.gate
        if kind in self.subagents:
            return self.subagents[kind]
        if kind not in self._named:
            g = copy.copy(self.gate)            # same table, key, session and transport; only the name on the tape
            g.agent = f"{self.gate.agent}/{kind}"
            self._named[kind] = g
        return self._named[kind]

    async def pre(self, ev: Mapping[str, Any], tool_use_id: Optional[str], context: Any) -> dict:
        try:
            gate = self.gate_for(ev)
            tool, args = door_args(str(ev.get("tool_name", "")), ev.get("tool_input") or {}, str(ev.get("cwd", "")))
            if not tool:
                raise ValueError("no tool name")
            d = await asyncio.to_thread(gate.decide, tool, args)
        except Exception as e:  # noqa: BLE001  fail closed: a call the gate did not decide does not run
            gate, d = self.gate, Decision(False, f"the gate adapter failed ({type(e).__name__}), so the call was not "
                                                 "checked", "hook")
        key = tool_use_id or ev.get("tool_use_id")
        if d.passes and key:
            self._pending[str(key)] = (gate, d)
        if d.passes:
            return {}                           # no opinion: the SDK's own permission flow goes on
        found = d.found_as()
        if self.mode == "shadow":
            return {"systemMessage": f"Gate: does not pass ({d.rule}): {d.reason} (shadow: it ran){found}"}
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                       "permissionDecisionReason": d.message() + found}}

    def _take(self, ev: Mapping[str, Any], tool_use_id: Optional[str]):
        return self._pending.pop(str(tool_use_id or ev.get("tool_use_id") or ""), None)

    async def post(self, ev: Mapping[str, Any], tool_use_id: Optional[str], context: Any) -> dict:
        got = self._take(ev, tool_use_id)
        if got:
            gate, d = got
            try:
                await asyncio.to_thread(gate.ran, d, result_text(ev.get("tool_response")))
            except Exception:  # noqa: BLE001  best effort: the decision is already on the tape
                pass
        return {}

    async def failed(self, ev: Mapping[str, Any], tool_use_id: Optional[str], context: Any) -> dict:
        got = self._take(ev, tool_use_id)
        if got:
            gate, d = got
            try:
                await asyncio.to_thread(gate.release, d)
            except Exception:  # noqa: BLE001
                pass
        return {}


def gate_hooks(gate: Gate, mode: str = "enforce", subagents: Optional[Mapping[str, Gate]] = None,
               timeout: float = 30.0, extra: Optional[Mapping[str, list]] = None) -> dict:
    """The `hooks` option of `ClaudeAgentOptions` with the gate in front of every tool call.

    `timeout` (seconds) bounds each callback; past it the SDK blocks the call. Keep it above the gate client's own
    timeout (`Gate(timeout=10.0)`). `extra` adds the application's own matchers, event by event, after the gate's."""
    from claude_agent_sdk import HookMatcher

    hooks = GateHooks(gate, mode, subagents)
    blocks = {"on_failure": "block"} if "on_failure" in {f.name for f in dataclasses.fields(HookMatcher)} else {}
    out = {
        "PreToolUse": [HookMatcher(matcher=None, hooks=[hooks.pre], timeout=timeout, **blocks)],
        "PostToolUse": [HookMatcher(matcher=None, hooks=[hooks.post], timeout=timeout)],
        "PostToolUseFailure": [HookMatcher(matcher=None, hooks=[hooks.failed], timeout=timeout)],
    }
    for event, matchers in (extra or {}).items():
        out.setdefault(event, []).extend(matchers)
    return out
