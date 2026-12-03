"""The client of the gate's action manager: decide, ran, release. Standard library only.

Settings, each also a keyword of `Gate(...)`:
  GATE_URL      https://splabs.io (default)
  GATE_TOKEN    the account's key for agents (a `psa_gate_...` key from the console)
  SPLABS_GATE_AGENT_KEY  the key of one agent of the console's registry (Agents; keyword `agent_key`), used in place
                of GATE_TOKEN: the gate decides that agent's actions under the table it is bound to, so GATE_TABLE may
                be left out (naming another table does not pass) and the tape names the registered agent
  GATE_TABLE    the rules table the agent works under
  GATE_SESSION  one name for every action of one task (default: one per process)
  GATE_AGENT    the agent's name, as it appears on the tape
  GATE_PRINCIPAL whose the calls are, as JSON: {"tenant": "acme", "credential": "crm-ro"} (optional, gate 2.13.0)
  GATE_RUN_LABEL a label for this run, written on each line of the tape so the console finds the run (optional);
                 never read to decide
Every answer names its line of the tape: `Decision.ref` (pasted into the console's search it finds the line) and
`Decision.action_id` (the row's number in the console), when the gate gave them.
The principal is set here, by the company's side, never by the model: a `_principal` field inside a tool call's
arguments is dropped and this one is sent in its place, so an agent cannot swap the tenant or the credential it acts
for. The gate makes it part of the action: an opening given for one principal does not pass for another.
If the gate cannot be reached the action does not pass (`fail_closed=True`, the default): an agent never acts
without an answer.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

BASE = "/api/gate/table/v1/manager"
AGENT_KEY_ENV = "SPLABS_GATE_AGENT_KEY"
PRINCIPAL = "_principal"    # whose the call is: set by the company's side, never by the model (gate 2.13.0)


class GateUnreachable(RuntimeError):
    pass


class DuplicateKey(ValueError):
    """JSON text that writes a key twice in one object. JSON parsers disagree on which of the two counts (Python and
    JavaScript keep the last, others the first or refuse), so the gate could decide on one value while the tool runs
    the other: such text is never decided and never forwarded."""


def _once(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise DuplicateKey(f"the key {k!r} is written twice in one object")
        seen.add(k)
    return dict(pairs)


def loads_once(text):
    """`json.loads` that refuses a key written twice in one object (DuplicateKey, a ValueError)."""
    return json.loads(text, object_pairs_hook=_once)


@dataclass
class Decision:
    passes: bool
    reason: str = ""
    rule: str = ""
    ref: str = ""
    raw: dict = field(default_factory=dict)
    action_id: Optional[int] = None

    def message(self) -> str:
        """What the agent reads when the action does not pass."""
        return f"DENIED by the gate (rule {self.rule}): {self.reason}" if not self.passes else ""

    def found_as(self) -> str:
        """The decision's reference on the tape, for a reply a person reads: ` [gate ref <ref>]`, or nothing when the
        gate gave none (it could not be reached, the request was refused)."""
        return f" [gate ref {self.ref}]" if self.ref else ""


def _urllib_transport(url: str, token: str, timeout: float):
    ctx = ssl.create_default_context()

    def send(path: str, body: dict) -> tuple[int, Any]:
        req = urllib.request.Request(url.rstrip("/") + path, json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                                              "User-Agent": "splabs-gate-sdk"})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.status, json.loads(r.read().decode() or "null")
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, raw
        except (urllib.error.URLError, OSError) as e:
            raise GateUnreachable(str(e)) from None
    return send


class Gate:
    def __init__(self, table: Optional[str] = None, session: Optional[str] = None, agent: Optional[str] = None,
                 url: Optional[str] = None, token: Optional[str] = None, timeout: float = 10.0,
                 fail_closed: bool = True, transport: Optional[Callable[[str, dict], tuple[int, Any]]] = None,
                 principal: Optional[dict] = None, run: Optional[str] = None, agent_key: Optional[str] = None):
        self.table = table or os.environ.get("GATE_TABLE", "")
        self.run = (run if run is not None else os.environ.get("GATE_RUN_LABEL", "")).strip()[:120]
        # an agent's key from the registry: the keyword, else the variable unless a token was given as a keyword
        agent_key = agent_key or (None if token else os.environ.get(AGENT_KEY_ENV)) or None
        if not self.table and not agent_key:          # a registered agent's key carries its table
            raise ValueError(f"name the rules table: Gate(table=...) or GATE_TABLE, or give an agent's key ({AGENT_KEY_ENV})")
        self.session = session or os.environ.get("GATE_SESSION") or f"s-{uuid.uuid4().hex[:12]}"
        self.agent = agent or os.environ.get("GATE_AGENT", "agent")
        self.fail_closed = fail_closed
        env = os.environ.get("GATE_PRINCIPAL")
        self.principal = dict(principal) if principal is not None else (json.loads(env) if env else None)
        if self.principal is not None and not (isinstance(self.principal, dict) and self.principal and all(
                isinstance(k, str) and isinstance(v, str) and v for k, v in self.principal.items())):
            raise ValueError("the principal is an object of texts: {\"tenant\": \"acme\", \"credential\": \"crm-ro\"}")
        self._send = transport or _urllib_transport(url or os.environ.get("GATE_URL", "https://splabs.io"),
                                                    agent_key or token or os.environ.get("GATE_TOKEN", ""), timeout)

    def decide(self, tool: str, args: dict, principal: Optional[dict] = None) -> Decision:
        """One action, before it runs. `principal` overrides the gate's own for this call (a harness that serves
        several tenants sets it per call); the model's arguments never carry it."""
        args = {k: v for k, v in (args or {}).items() if k != PRINCIPAL}
        who = principal if principal is not None else self.principal
        if who:
            args[PRINCIPAL] = dict(who)
        body = {"table": self.table, "session": self.session, "agent": self.agent, "tool": tool, "args": args}
        if not self.table:                            # an agent's key: the gate uses the table the agent is bound to
            del body["table"]
        if self.run:
            body["run"] = self.run
        try:
            status, r = self._send(f"{BASE}/decide", body)
        except GateUnreachable as e:
            if self.fail_closed:
                return Decision(False, f"the gate could not be reached ({e}), so the action was not checked", "unreachable")
            raise
        if status != 200 or not isinstance(r, dict):
            detail = r.get("detail") if isinstance(r, dict) else r
            return Decision(False, f"the gate refused the request (HTTP {status}): {detail}", "request")
        aid = r.get("action_id")
        return Decision(bool(r.get("passes")), r.get("reason", ""), r.get("rule", ""), r.get("ref", ""), r,
                        aid if isinstance(aid, int) and not isinstance(aid, bool) else None)

    def ran(self, d: Decision, result: Optional[str] = None) -> None:
        """The passed action ran. Best effort: the decision is already on the tape."""
        if d.passes and d.ref:
            try:
                self._send(f"{BASE}/ran", {"session": self.session, "ref": d.ref,
                                           **({"result": result[:4000]} if isinstance(result, str) else {})})
            except GateUnreachable:
                pass

    def release(self, d: Decision) -> None:
        """The passed action did not run (an error, the agent gave up)."""
        if d.passes and d.ref:
            try:
                self._send(f"{BASE}/release", {"session": self.session, "ref": d.ref})
            except GateUnreachable:
                pass
