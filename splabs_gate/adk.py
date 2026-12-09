"""Google ADK (Agent Development Kit) teams behind the gate version 4: one plugin for the whole run. Needs `google-adk`
(imported only here).

    from google.adk.runners import InMemoryRunner
    from splabs_gate.adk import GatePlugin
    from splabs_gate.delegation import ChainGate

    plugin = GatePlugin(ChainGate(table="office"), TASKS, root="support")
    runner = InMemoryRunner(agent=support, app_name="office", plugins=[plugin])

An agent callback belongs to one agent; a plugin sees every tool call of every agent of the run, the agents used as
tools included (ADK passes the plugins to their nested runs). Each call is decided with the agent that makes it as who
acts (`actor`, read by the rules as `principal.actor`); the gate reads no task and no chain. A transfer
(`transfer_to_agent`) or an agent tool (`AgentTool`) is first decided as the table's tool `door`, with the field
`agent` naming the agent called: who may hand work to whom is a condition on `principal.actor` and `args.agent`. On
the plugin's side, an agent with no declared task (`TASKS`) is never handed work, and an agent no one handed work to
has none of its calls sent. A refused call does not run: the agent reads `{"error": <the gate's reason>}` as the
tool's result. An agent tool's result is checked on the way back (`/manager/reply`, against that agent's `result` in
the table) before its caller reads it.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.agent_tool import AgentTool

from .delegation import Conversation

TRANSFER = "transfer_to_agent"


class GatePlugin(BasePlugin):
    def __init__(self, gate, tasks: dict, root: str, door: str = "handoff", forms: Optional[dict] = None,
                 name: str = "splabs_gate"):
        super().__init__(name=name)
        self.gate, self.tasks, self.door = gate, tasks, door
        self.forms = forms or {}            # not sent: the gate checks a reply against the agent's `result`
        self.convs = {root: Conversation(root, tasks[root])}
        self.pending = {}

    def _refuse(self, text: str) -> dict:
        return {"error": text}

    async def before_tool_callback(self, *, tool, tool_args: dict, tool_context) -> Optional[dict]:
        me = tool_context.agent_name
        conv = self.convs.get(me)
        if conv is None:
            return self._refuse(f"{me} acts outside the chain: no agent handed it work")
        target = tool_args.get("agent_name") if tool.name == TRANSFER else (
            tool.agent.name if isinstance(tool, AgentTool) else None)
        if target is not None:
            if target not in self.tasks:
                return self._refuse(f"no task is declared for {target}")
            d = self.gate.decide(conv, self.door, {"agent": str(target)})
            if not d.passes:
                return self._refuse(d.message())
            self.gate.ran(conv, d)
            self.convs[target] = conv.hand_down(str(target), self.tasks[target])
            return None
        d = self.gate.decide(conv, tool.name, dict(tool_args))
        if not d.passes:
            return self._refuse(d.message())
        self.pending[getattr(tool_context, "function_call_id", None) or id(tool_args)] = (conv, d)
        return None

    async def after_tool_callback(self, *, tool, tool_args: dict, tool_context, result: Any) -> Optional[dict]:
        if isinstance(tool, AgentTool):
            target = tool.agent.name
            reply = result.get("result", result) if isinstance(result, dict) else result
            if isinstance(reply, str):
                try:
                    reply = json.loads(reply)
                except ValueError:
                    pass
            ok, why = self.gate.reply(target, reply)
            if not ok:
                return self._refuse(f"the reply of {target} did not pass the gate: {why}")
            return None
        key = getattr(tool_context, "function_call_id", None) or id(tool_args)
        conv, d = self.pending.pop(key, (None, None))
        if d is not None:
            self.gate.ran(conv, d)
        return None
