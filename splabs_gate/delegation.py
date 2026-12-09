"""Agents that hand work to other agents, behind the gate version 4. Standard library only.

The gate keeps no memory and does not read a chain of delegations (the table format of version 4 removed the task
contract and delegation: `task`, `session`, `chain`). What reaches the rules of an action is the
action, who acts and the company's records. This module keeps, on the company's side, which agent acts in a run: a
`Conversation` is one agent of one run (its name, its standing task and the agents above it, kept for the company's
own use and never sent). `ChainGate` sends each action to the hosted gate on the route of the company's sender
(`/manager/action`, a key of scope `sender`: who acts comes from the orchestrator, never from an agent), with the
conversation's agent as `actor`, which the rules read as `principal.actor`.

    from splabs_gate.delegation import ChainGate, Conversation

    gate = ChainGate(table="office")                         # GATE_URL, GATE_TOKEN (a psa_send_ key)
    root = Conversation("support", task=TASKS["support"])
    d = gate.decide(root, "read_file", {"path": "/data/a.txt"})       # decided with actor "support"
    d = gate.decide(root, "handoff", {"agent": "helper"})            # the handing is an action like any other
    helper = root.hand_down("helper", TASKS["helper"])               # after the handing passed
    d = gate.decide(helper, "read_file", {"path": "/etc/passwd"})    # decided with actor "helper"
    ok, why = gate.reply("helper", {"posted": True})                 # the way back, before the reply reaches support

What each agent may do is written in the table, on who acts: a CEL condition on `principal.actor` (`args.agent in
["helper"] && principal.actor == "support"` on the `handoff` tool says who may hand work to whom), or one table per
agent (`ChainGate(table=...)` per agent). The engine does not narrow an agent's rights by the agents above it, so a
table that must hold a helper to less than its caller says so for the helper. What an agent sends back passes in the
form the table declares for it (`/manager/reply`, against that agent's `result`).
"""
from __future__ import annotations

import os
import uuid
from typing import Any, Callable, Optional

from .client import BASE, NOT_DECIDED, Decision, GateUnreachable, _urllib_transport, unparsed


class Conversation:
    """One agent of one run, on the company's side: who acts (`agent`, sent to the gate as `actor`), its standing
    task and the agents above it (`task`, `chain`: kept for the company's own records; the gate reads neither)."""

    def __init__(self, agent: str, task: dict, chain: Optional[list] = None,
                 boundaries: Optional[dict] = None, run: Optional[str] = None):
        if not isinstance(task, dict):
            raise ValueError("a task is an object: {\"hosts\": {...}, \"agents\": [...], ...}")
        self.agent, self.task = agent, task
        self.chain = list(chain or [])
        self.boundaries = boundaries or {}
        self.run = run or f"run-{uuid.uuid4().hex[:12]}"

    def record(self) -> dict:
        """The conversation's record, for the company's own log. It is not sent: the gate version 4 reads no task and
        no chain."""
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
    """The hosted gate for the actions of agents that hand work to each other. `decide` sends the action with who
    acts (the conversation's agent); if the gate cannot be reached the action does not pass."""

    def __init__(self, table: Optional[str] = None, url: Optional[str] = None, token: Optional[str] = None,
                 timeout: float = 10.0, transport: Optional[Callable[[str, dict], tuple[int, Any]]] = None):
        self.table = table or os.environ.get("GATE_TABLE", "")
        if not self.table:
            raise ValueError("name the rules table: ChainGate(table=...) or GATE_TABLE")
        self._send = transport or _urllib_transport(url or os.environ.get("GATE_URL", "https://splabs.io"),
                                                    token or os.environ.get("GATE_TOKEN", ""), timeout)

    def decide(self, conv: Conversation, tool: str, args: dict, objects: Optional[dict] = None) -> Decision:
        """`objects`: what else the company's side sends for the rules (`record`, `clock`, `day`, `listed`, ...; see
        `/manager/action`). Who acts is the conversation's agent unless `objects` names an `actor` itself."""
        if unparsed(args):
            return Decision(False, NOT_DECIDED, "unparsed")
        body = {"table": self.table, "session": conv.run, "agent": conv.agent, "tool": tool, "args": args or {},
                "objects": {"actor": conv.agent, **(objects or {})}}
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
