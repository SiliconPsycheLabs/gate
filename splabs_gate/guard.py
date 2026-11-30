"""Put the gate in front of any Python function an agent calls: the call is decided before it runs.

    from splabs_gate import Gate
    from splabs_gate.guard import guard

    gate = Gate(table="crm_agent", agent="support-bot")

    @guard(gate)
    def send_mail(to: str, subject: str, body: str = "") -> str:
        ...

`send_mail(...)` asks the gate with the function's name and its arguments (defaults included, by name). When the
call passes it runs and the gate is told it ran (`ran`, with the result when it is text or JSON); when it raises,
the gate is told it did not run (`release`) and the error goes on. When the call does not pass the function does
not run: the agent gets the gate's reason as the function's return value (`on_deny="message"`, the default, since
an agent reads a tool's output), or `GateDenied` is raised (`on_deny="raise"`).

The framework adapters (`splabs_gate.langchain`, `splabs_gate.openai_agents`, `splabs_gate.crewai`) all go through
`call_guarded` / `acall_guarded` here. Nothing in this module holds a rule.

The call that runs is the call that was checked (gate 2.13.0). The decorator runs the function on its own deep copy of the
arguments, taken before the gate is asked, so a caller that changes an argument object after the check cannot change
what runs. Every guarded call also reads the arguments again just before it runs: if they no longer equal what the
gate decided on, the call does not run (the decision is released) and the agent is told why.
"""
from __future__ import annotations

import asyncio
import copy
import functools
import inspect
import json
from typing import Any, Awaitable, Callable, Optional

from .client import Decision, Gate


class GateDenied(PermissionError):
    """Raised by a guarded call that did not pass, when `on_deny="raise"`."""

    def __init__(self, decision: Decision):
        super().__init__(decision.message())
        self.decision = decision


def plain(args: Any) -> dict:
    """The arguments as JSON can carry them: what is not JSON is sent as its text."""
    if not isinstance(args, dict):
        args = {"input": args}
    return json.loads(json.dumps(args, default=str))


def result_text(out: Any) -> Optional[str]:
    """What the gate is told the call returned: text as it is, JSON as JSON, anything else nothing."""
    if isinstance(out, str):
        return out
    try:
        return json.dumps(out)
    except (TypeError, ValueError):
        return None


CHANGED = ("the arguments changed after the gate decided on them, so the call did not run: ask again with the "
           "arguments you mean to run")


def _snapshot(a: tuple, k: dict) -> tuple:
    """The call's own copy of its arguments. An argument that cannot be copied (a lock, a client) is kept as it is;
    the check just before the run still sees a change to its JSON form."""
    try:
        return copy.deepcopy((a, k))
    except Exception:  # noqa: BLE001
        return a, k


def _changed(on_deny: str):
    """The answer when the arguments moved between the decision and the run (the decision is released first)."""
    return _denied(Decision(False, CHANGED, "changed"), on_deny)


def _denied(d: Decision, on_deny: str):
    if on_deny == "raise":
        raise GateDenied(d)
    return d.message()


def call_guarded(gate: Gate, tool: str, args: Any, run: Callable[[], Any], on_deny: str = "message") -> Any:
    """Ask the gate, then run the call only when it passes and its arguments are still the ones decided on."""
    checked = plain(args)
    d = gate.decide(tool, checked)
    if not d.passes:
        return _denied(d, on_deny)
    if plain(args) != checked:
        gate.release(d)
        return _changed(on_deny)
    try:
        out = run()
    except BaseException:
        gate.release(d)
        raise
    gate.ran(d, result_text(out))
    return out


async def acall_guarded(gate: Gate, tool: str, args: Any, run: Callable[[], Awaitable[Any]],
                        on_deny: str = "message") -> Any:
    """The same for a coroutine. The client is blocking, so it is asked off the event loop."""
    checked = plain(args)
    d = await asyncio.to_thread(gate.decide, tool, checked)
    if not d.passes:
        return _denied(d, on_deny)
    if plain(args) != checked:
        await asyncio.to_thread(gate.release, d)
        return _changed(on_deny)
    try:
        out = await run()
    except BaseException:
        await asyncio.to_thread(gate.release, d)
        raise
    await asyncio.to_thread(gate.ran, d, result_text(out))
    return out


def guard(gate: Gate, name: Optional[str] = None, on_deny: str = "message"):
    """Decorator: the function (plain or `async`) is decided by the gate under `name` (default: its own name)."""
    if on_deny not in ("message", "raise"):
        raise ValueError("on_deny is 'message' or 'raise'")

    def wrap(fn):
        sig, tool = inspect.signature(fn), name or fn.__name__

        def args_of(a, k):
            bound = sig.bind(*a, **k)
            bound.apply_defaults()
            return dict(bound.arguments)

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def ainner(*a, **k):
                a, k = _snapshot(a, k)
                return await acall_guarded(gate, tool, args_of(a, k), lambda: fn(*a, **k), on_deny)
            return ainner

        @functools.wraps(fn)
        def inner(*a, **k):
            a, k = _snapshot(a, k)
            return call_guarded(gate, tool, args_of(a, k), lambda: fn(*a, **k), on_deny)
        return inner
    return wrap
