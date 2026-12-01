"""The OpenAI Agents SDK (`openai-agents`): each function tool is decided by the gate before it runs.

    from agents import Agent, Runner
    from splabs_gate import Gate
    from splabs_gate.openai_agents import gate_agent

    agent = gate_agent(Agent(name="support", tools=[refund_order, send_mail]), Gate(table="shop_agent"))
    Runner.run_sync(agent, "...")

`gate_agent` returns a copy of the agent whose function tools ask the gate first; `gate_function_tool` does it for
one tool. The model sees the same tool; a call that does not pass does not run, and the model reads the gate's
reason as the tool's output. Hosted tools (web search, file search, computer use) run on OpenAI's side and are not
function calls: put them behind the gate by leaving them out of the agent. Works with any model the SDK drives
(OpenAI, or a vLLM / Ollama server through its OpenAI-compatible API). Imports nothing from `agents` itself.
"""
from __future__ import annotations

import dataclasses
import json
from typing import Iterable, Optional

from .client import DuplicateKey, Gate, loads_once
from .guard import acall_guarded


def gate_function_tool(tool, gate: Gate, on_deny: str = "message"):
    """One `FunctionTool` behind the gate (other tools are returned as they are)."""
    if not (dataclasses.is_dataclass(tool) and hasattr(tool, "on_invoke_tool")):
        return tool
    inner, name = tool.on_invoke_tool, tool.name

    async def on_invoke_tool(ctx, raw: str):
        try:
            args = loads_once(raw) if raw else {}
        except DuplicateKey:            # the tool parses `raw` itself: a value written twice is never decided on
            args = {"_unparsed": raw}
        except ValueError:
            args = {"input": raw}
        return await acall_guarded(gate, name, args, lambda: inner(ctx, raw), on_deny)
    return dataclasses.replace(tool, on_invoke_tool=on_invoke_tool)


def gate_agent(agent, gate: Gate, on_deny: str = "message", skip: Optional[Iterable[str]] = None):
    """A copy of the agent with its function tools behind the gate, except those named in `skip`."""
    skip = set(skip or ())
    tools = [t if getattr(t, "name", None) in skip else gate_function_tool(t, gate, on_deny) for t in agent.tools]
    return agent.clone(tools=tools)


# ---- a team of agents: handoffs and agents used as tools, under one chain (engine 2.16.0 and 2.17.0) ----------------

class GateRefused(RuntimeError):
    """A handoff the gate did not let pass. The SDK has no way to refuse a handoff and stay with the same agent, so the
    run stops here: the work does not reach the agent it was handed to."""


def agent_tool(helper, tool_name: str, tool_description: str, reply_form: Optional[dict] = None):
    """`helper.as_tool(...)` for a team behind the gate: `gate_team` builds the tool for each agent that uses it, so
    the helper runs under that agent's chain and its answer passes the reply gate. `reply_form` is the form the table
    declares for the helper's reply (`replies`), used only to tell which fields come back as content read."""
    return {"_splabs_helper": helper, "name": tool_name, "description": tool_description, "form": reply_form}


def gate_team(agent, gate, tasks: dict, conversation=None, door: str = "handoff", reads: Iterable[str] = (),
              on_deny: str = "message"):
    """A copy of `agent` and of every agent it can hand work to, each with its function tools asked of the gate under
    its own place in the chain (`splabs_gate.delegation`): the agent called holds at most what the agents above it hold.

    `gate` is a `ChainGate`; `tasks` maps each agent's name to its standing task, as the company declares it; the table
    has a door `door` with `"delegates": {"agent": "agent"}`. A handoff and a call to an `agent_tool` are decided at
    that door first (an agent the task names, never back up the chain); a refused handoff stops the run (GateRefused),
    a refused agent tool answers with the reason. What a tool named in `reads` returns is content read (rule 26: it
    leaves only toward the task's destinations), for every agent of the run. An agent tool's answer passes the reply
    gate (`ChainGate.reply`) before its caller sees it: a JSON object in the declared form, or nothing of it."""
    import asyncio

    from agents import handoff as make_handoff

    from .delegation import Conversation
    conversation = conversation or Conversation(agent.name, tasks[agent.name])
    reads = set(reads)

    def denied(d):
        return d.message() if on_deny == "message" else (_ for _ in ()).throw(GateRefused(d.message()))

    def wrap_tool(tool, conv):
        if not (dataclasses.is_dataclass(tool) and hasattr(tool, "on_invoke_tool")):
            return tool
        inner, name = tool.on_invoke_tool, tool.name

        async def on_invoke_tool(ctx, raw: str):
            try:
                args = loads_once(raw) if raw else {}
            except DuplicateKey:
                args = {"_unparsed": raw}
            except ValueError:
                args = {"input": raw}
            d = await asyncio.to_thread(gate.decide, conv, name, args)
            if not d.passes:
                return denied(d)
            try:
                out = await inner(ctx, raw)
            except BaseException:
                await asyncio.to_thread(gate.release, conv, d)
                raise
            await asyncio.to_thread(gate.ran, conv, d)
            if name in reads:
                conv.read_from(name, out if isinstance(out, str) else json.dumps(out, default=str))
            return out
        return dataclasses.replace(tool, on_invoke_tool=on_invoke_tool)

    def helper_tool(spec, conv):
        helper = spec["_splabs_helper"]
        child = conv.hand_down(helper.name, tasks[helper.name])
        base = wrap(helper, child).as_tool(tool_name=spec["name"], tool_description=spec["description"])
        inner = base.on_invoke_tool

        async def on_invoke_tool(ctx, raw: str):
            d = await asyncio.to_thread(gate.decide, conv, door, {"agent": helper.name})
            if not d.passes:
                return denied(d)
            await asyncio.to_thread(gate.ran, conv, d)
            try:
                text = loads_once(raw).get("input", raw) if raw else ""
            except (ValueError, AttributeError):
                text = raw
            if conv.read:
                conv.read_from(f"the message of {conv.agent}", str(text))
            out = await inner(ctx, raw)
            try:
                reply = loads_once(out) if isinstance(out, str) else out
            except ValueError:
                reply = out
            ok, why = await asyncio.to_thread(gate.reply, helper.name, reply)
            if not ok:
                return f"the reply of {helper.name} did not pass the gate: {why}"
            conv.hand_back(child, reply, spec.get("form"))
            return out if isinstance(out, str) else json.dumps(out)
        return dataclasses.replace(base, on_invoke_tool=on_invoke_tool)

    def wrap_handoff(h, conv):
        target = getattr(h, "_agent_ref", None) if not hasattr(h, "tools") else h
        target = target() if callable(target) and not hasattr(target, "tools") else target
        name = getattr(target, "name", None) or getattr(h, "agent_name", "")
        above = [link["agent"] for link in conv.chain] + [conv.agent]
        wrapped = wrap(target, conv.hand_down(name, tasks[name])) if name not in above and name in tasks else target
        made = make_handoff(wrapped)
        inner = made.on_invoke_handoff

        async def on_invoke_handoff(ctx, input_json):
            d = await asyncio.to_thread(gate.decide, conv, door, {"agent": name})
            if not d.passes:
                raise GateRefused(d.message())
            await asyncio.to_thread(gate.ran, conv, d)
            return await inner(ctx, input_json)
        return dataclasses.replace(made, on_invoke_handoff=on_invoke_handoff)

    def wrap(a, conv):
        tools = [helper_tool(t, conv) if isinstance(t, dict) and "_splabs_helper" in t else wrap_tool(t, conv)
                 for t in a.tools]
        return a.clone(tools=tools, handoffs=[wrap_handoff(h, conv) for h in a.handoffs])

    return wrap(agent, conversation)
