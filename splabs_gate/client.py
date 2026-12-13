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
  GATE_RUN_LABEL a label for this run, written on each line of the tape so the console finds the run (optional);
                 never read to decide
Every answer names its line of the tape: `Decision.ref` (pasted into the console's search it finds the line) and
`Decision.action_id` (the row's number in the console), when the gate gave them.
Who acts is the company's word, never the agent's (gate version 4): the hosted gate drops every argument whose name starts with `_` and reads who acts only from the company's connector
(`actor`) or, on `/manager/action`, from the actor the company's side sends with the objects. An agent's key cannot
state it, so this client sends no principal: `principal=` and `GATE_PRINCIPAL`, kept from engine 2.13.0 so a caller
that sets them does not break, are not sent and give a warning. A `_principal` the model writes into a tool call is
dropped here too. An opening a person gives is for the tool and its arguments.
If the gate cannot be reached the action does not pass (`fail_closed=True`, the default): an agent never acts
without an answer.
"""
from __future__ import annotations

import json
import os
import ssl
import warnings
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

BASE = "/api/gate/table/v1/manager"
AGENT_KEY_ENV = "SPLABS_GATE_AGENT_KEY"
PRINCIPAL = "_principal"    # engine 2.13.0's field for who acts; version 4 drops it, so it is never sent
NOT_SENT = ("the principal is not sent: on gate version 4 who acts is the company's word, given by its connector "
            "(actor) or by the company's side on /manager/action, never by an agent's key")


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


UNPARSED = "_unparsed"      # the adapters' mark for arguments that are not one JSON object, or write a key twice
NOT_DECIDED = ("the arguments are not one JSON object, or write a key twice (parsers disagree on which value counts): "
               "the call is not decided and does not run")


def unparsed(args) -> bool:
    """Whether an adapter marked the arguments as unreadable (`_unparsed`, at the top or under `arguments`). Such a
    call is refused here and never sent: the hosted gate drops every argument whose name starts with `_`, so it would
    decide on what is left while the tool runs the raw text."""
    if not isinstance(args, dict):
        return False
    inner = args.get("arguments")
    return UNPARSED in args or (isinstance(inner, dict) and UNPARSED in inner)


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


def current_traceparent() -> str:
    """The W3C traceparent of the current OpenTelemetry span, or "" (no OpenTelemetry API, no valid span)."""
    try:
        from opentelemetry import trace
    except ImportError:
        return ""
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return ""
    return f"00-{ctx.trace_id:032x}-{ctx.span_id:016x}-{int(ctx.trace_flags):02x}"


def _urllib_transport(url: str, token, timeout: float):
    """`token` is a key, or a function giving a fresh token on each call: a short-lived token of the company's identity
    provider (OIDC / JWT), which the function asks again when the one it holds is about to expire."""
    ctx = ssl.create_default_context()

    def send(path: str, body: dict) -> tuple[int, Any]:
        bearer = token() if callable(token) else token
        req = urllib.request.Request(url.rstrip("/") + path, json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json",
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
                 url: Optional[str] = None, token=None, timeout: float = 10.0,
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
        if principal is not None or os.environ.get("GATE_PRINCIPAL"):
            warnings.warn(NOT_SENT, stacklevel=2)
        self._send = transport or _urllib_transport(url or os.environ.get("GATE_URL", "https://splabs.io"),
                                                    agent_key or token or os.environ.get("GATE_TOKEN", ""), timeout)

    def decide(self, tool: str, args: dict, principal: Optional[dict] = None, traceparent: Optional[str] = None) -> Decision:
        """One action, before it runs. `principal` is kept for callers of engine 2.13.0 and is not sent (NOT_SENT).
        `traceparent`: the W3C trace context of the agent's step; when not given, the current OpenTelemetry span's,
        if the OpenTelemetry API is installed and a span is recording. It joins the decision to the agent framework's
        trace outside the gate and never changes the answer."""
        if principal is not None:
            warnings.warn(NOT_SENT, stacklevel=2)
        if unparsed(args):
            return Decision(False, NOT_DECIDED, "unparsed")
        args = {k: v for k, v in (args or {}).items() if k != PRINCIPAL}
        body = {"table": self.table, "session": self.session, "agent": self.agent, "tool": tool, "args": args}
        if not self.table:                            # an agent's key: the gate uses the table the agent is bound to
            del body["table"]
        if self.run:
            body["run"] = self.run
        tp = traceparent or current_traceparent()
        if tp:
            body["traceparent"] = tp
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
