"""Agents that hand work to other agents, behind the gate (engine 2.16.0 and 2.17.0). Standard library only.

The gate keeps no memory: who handed work to whom is a fact the company's side keeps and sends with every action. This
module keeps it. A `Conversation` is the record of one agent in one run: its name, its task, the chain of agents above
it. Nothing of what an agent read or did goes in it (3.0.0: the gate keeps no memory and does not read where a
value came from). `ChainGate` sends each action to the
hosted gate with that record (`/manager/action`, the route of the company's sender: the record comes from the
orchestrator, never from an agent, so it takes a key of scope `sender`).

    from splabs_gate.delegation import ChainGate, Conversation

    gate = ChainGate(table="office")                         # GATE_URL, GATE_TOKEN (a psa_send_ key)
    root = Conversation("support", task=TASKS["support"])    # the owner's task for the agent the user talks to
    d = gate.decide(root, "read_file", {"path": "/data/a.txt"})
    helper = root.hand_down("helper", TASKS["helper"])       # after gate.decide(root, "handoff", {"agent": "helper"})
    d = gate.decide(helper, "read_file", {"path": "/etc/passwd"})   # held to what support may do: does not pass
    ok, why = gate.reply("helper", {"posted": True})         # the reply gate, before the reply reaches support

The rules the gate applies: the agent called holds its own task narrowed by every task above it;
work is handed only to an agent the task names and never back up the chain; what an agent sends back passes in the
form the table declares. The tasks are the
company's: `TASKS` maps each agent to its standing task, the model never writes one.
"""
from __future__ import annotations

import os
import uuid
from typing import Any, Callable, Optional

from .client import BASE, Decision, GateUnreachable, _urllib_transport


class Conversation:
    """The record of one agent in one run: who acts, with which task, under which chain of grants."""

    def __init__(self, agent: str, task: dict, chain: Optional[list] = None,
                 boundaries: Optional[dict] = None, run: Optional[str] = None):
        if not isinstance(task, dict):
            raise ValueError("a task is an object: {\"hosts\": {...}, \"agents\": [...], ...}")
        self.agent, self.task = agent, task
        self.chain = list(chain or [])
        self.boundaries = boundaries or {}
        self.run = run or f"run-{uuid.uuid4().hex[:12]}"

    def record(self) -> dict:
        """The conversation's record as the gate reads it (`session` in the objects of an action)."""
        r = {"agent": self.agent, "task": self.task, "chain": self.chain}
        if self.boundaries:
            r["boundaries"] = self.boundaries
        return r

    def hand_down(self, agent: str, task: dict, message: Optional[str] = None) -> "Conversation":
        """The record of `agent`, to which this agent hands work (after the gate let the handing pass): the chain
        grows by this agent and its task. `message` is accepted and not recorded."""
        return Conversation(agent, task, self.chain + [{"agent": self.agent, "task": self.task}], self.boundaries,
                            self.run)


class ChainGate:
    """The hosted gate for actions of a delegation chain. `decide` sends the action with its conversation's record;
    if the gate cannot be reached the action does not pass."""

    def __init__(self, table: Optional[str] = None, url: Optional[str] = None, token: Optional[str] = None,
                 timeout: float = 10.0, transport: Optional[Callable[[str, dict], tuple[int, Any]]] = None):
        self.table = table or os.environ.get("GATE_TABLE", "")
        if not self.table:
            raise ValueError("name the rules table: ChainGate(table=...) or GATE_TABLE")
        self._send = transport or _urllib_transport(url or os.environ.get("GATE_URL", "https://splabs.io"),
                                                    token or os.environ.get("GATE_TOKEN", ""), timeout)

    def decide(self, conv: Conversation, tool: str, args: dict, objects: Optional[dict] = None) -> Decision:
        body = {"table": self.table, "session": conv.run, "agent": conv.agent, "tool": tool, "args": args or {},
                "objects": {**(objects or {}), "session": conv.record()}}
        try:
            status, r = self._send(f"{BASE}/action", body)
        except GateUnreachable as e:
            return Decision(False, f"the gate could not be reached ({e}), so the action was not checked", "unreachable")
        if status != 200 or not isinstance(r, dict):
            detail = r.get("detail") if isinstance(r, dict) else r
            return Decision(False, f"the gate refused the request (HTTP {status}): {detail}", "request")
        return Decision(bool(r.get("passes")), r.get("reason", ""), r.get("rule", ""), r.get("ref", ""), r)

    def ran(self, conv: Conversation, d: Decision) -> None:
        if d.passes and d.ref:
            try:
                self._send(f"{BASE}/ran", {"session": conv.run, "ref": d.ref})
            except GateUnreachable:
                pass

    def release(self, conv: Conversation, d: Decision) -> None:
        if d.passes and d.ref:
            try:
                self._send(f"{BASE}/release", {"session": conv.run, "ref": d.ref})
            except GateUnreachable:
                pass

    def reply(self, agent: str, reply: Any) -> tuple[bool, str]:
        """The reply gate: (True, "") when `agent`'s reply is in the form the table declares; else (False, reason).
        If the gate cannot be reached the reply does not pass."""
        try:
            status, r = self._send(f"{BASE}/reply", {"table": self.table, "agent": agent, "reply": reply})
        except GateUnreachable as e:
            return False, f"the gate could not be reached ({e}), so the reply was not checked"
        if status != 200 or not isinstance(r, dict):
            return False, f"the gate refused the request (HTTP {status})"
        return bool(r.get("passes")), r.get("reason", "")
