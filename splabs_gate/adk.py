"""Google ADK (Agent Development Kit) teams under one chain of delegations (engine 2.16.0 and 2.17.0): one plugin for
the whole run. Needs `google-adk` (imported only here).

    from google.adk.runners import InMemoryRunner
    from splabs_gate.adk import GatePlugin
    from splabs_gate.delegation import ChainGate

    plugin = GatePlugin(ChainGate(table="office"), TASKS, root="support", forms=REPLY_FORMS)
    runner = InMemoryRunner(agent=support, app_name="office", plugins=[plugin])

An agent callback belongs to one agent; a plugin sees every tool call of every agent of the run, the agents used as
tools included (ADK passes the plugins to their nested runs). The plugin keeps each agent's record in the chain: the
root agent holds `TASKS[root]`; an agent reached by `transfer_to_agent` or used as a tool (`AgentTool`) holds its
standing task narrowed by the agents above it. A transfer or an agent tool is decided at the table's door `door`
(`"delegates": {"agent": "agent"}`) first; an agent no one handed work to holds nothing. A refused call does not run:
the agent reads `{"error": <the gate's reason>}` as the tool's result. An agent tool's result passes the reply gate
(`forms`: the reply forms the table declares, to know which fields come back as content read). What a tool named in
`reads` returns is content read for the rest of the run.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Optional

from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.agent_tool import AgentTool

from .delegation import Conversation

TRANSFER = "transfer_to_agent"


class GatePlugin(BasePlugin):
    def __init__(self, gate, tasks: dict, root: str, door: str = "handoff", forms: Optional[dict] = None,
                 reads: Iterable[str] = (), name: str = "splabs_gate"):
        super().__init__(name=name)
        self.gate, self.tasks, self.door = gate, tasks, door
        self.forms, self.reads = forms or {}, set(reads)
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
            if isinstance(tool, AgentTool) and conv.read:
                conv.read_from(f"the message of {me}", json.dumps(tool_args, default=str))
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
            caller = self.convs.get(tool_context.agent_name)
            if caller is not None and target in self.convs:
                caller.hand_back(self.convs[target], reply, self.forms.get(target))
            return None
        key = getattr(tool_context, "function_call_id", None) or id(tool_args)
        conv, d = self.pending.pop(key, (None, None))
        if d is not None:
            self.gate.ran(conv, d)
            if tool.name in self.reads:
                conv.read_from(tool.name, result if isinstance(result, str) else json.dumps(result, default=str))
        return None
