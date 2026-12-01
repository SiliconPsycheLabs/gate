"""LangGraph teams (a supervisor and its workers, `langgraph-supervisor`) under one chain of delegations (engine 2.16.0
and 2.17.0). Needs `langchain-core`, `langgraph` and `langgraph-supervisor` (imported only here).

    from splabs_gate.delegation import ChainGate, Conversation
    from splabs_gate.langgraph import chain_tools, gated_handoff, gated_worker

    gate = ChainGate(table="office")                           # a sender's key
    root = Conversation("support", TASKS["support"])
    helper_conv = root.hand_down("helper", TASKS["helper"])
    helper = gated_worker(create_react_agent(model, chain_tools(helper_tools, gate, helper_conv), name="helper"),
                          gate, helper_conv, root, form=REPLY_FORMS["helper"])
    team = create_supervisor([helper], model=model, tools=chain_tools(support_tools, gate, root)
                             + [gated_handoff("helper", gate, root)]).compile()

`chain_tools`: each tool is asked of the gate under the agent's place in the chain (the worker holds at most what the
supervisor holds). `gated_handoff`: the handoff tool, decided at the table's door `door` (`"delegates": {"agent":
"agent"}`) before control moves; a refused handoff stays with the supervisor, which reads the reason. `gated_worker`:
the worker's last answer passes the reply gate before the supervisor sees it (in the declared form, or replaced by the
refusal), and its free-text fields come back as content read. What a tool named in `reads` returns is content read.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Optional


def chain_tools(tools: Iterable, gate, conv, reads: Iterable[str] = (), on_deny: str = "message") -> list:
    """LangChain tools asked of the gate (`ChainGate`) under `conv`, the agent's record in the chain."""
    from langchain_core.tools import BaseTool, StructuredTool

    reads = set(reads)

    def one(tool):
        if not isinstance(tool, BaseTool):
            raise TypeError("chain_tools takes LangChain tools (BaseTool)")
        name = tool.name

        def decided(kwargs, run):
            d = gate.decide(conv, name, kwargs)
            if not d.passes:
                if on_deny == "raise":
                    raise PermissionError(d.message())
                return d.message()
            try:
                out = run()
            except BaseException:
                gate.release(conv, d)
                raise
            gate.ran(conv, d)
            if name in reads:
                conv.read_from(name, out if isinstance(out, str) else json.dumps(out, default=str))
            return out

        def run(**kwargs: Any) -> Any:
            return decided(kwargs, lambda: tool.invoke(kwargs))
        return StructuredTool.from_function(func=run, name=name, description=tool.description,
                                            args_schema=tool.args_schema, infer_schema=False)
    return [one(t) for t in tools]


def gated_handoff(agent_name: str, gate, conv, door: str = "handoff", **kwargs):
    """The supervisor's handoff tool to `agent_name`, decided by the gate before control moves."""
    from langchain_core.tools import StructuredTool
    from langgraph_supervisor import create_handoff_tool

    inner = create_handoff_tool(agent_name=agent_name, **kwargs)

    def handoff(state, tool_call_id):
        d = gate.decide(conv, door, {"agent": agent_name})
        if not d.passes:
            return d.message()                      # control stays with the supervisor, which reads the reason
        gate.ran(conv, d)
        return inner.func(state=state, tool_call_id=tool_call_id)

    tool = StructuredTool.from_function(func=handoff, name=inner.name, description=inner.description,
                                        args_schema=inner.args_schema, infer_schema=False)
    tool.metadata = dict(inner.metadata or {})
    return tool


def gated_worker(agent, gate, conv, caller, form: Optional[dict] = None):
    """`agent` (a compiled worker graph) with its last answer through the reply gate before the supervisor sees it.
    The answer is read as JSON when it is JSON; a reply the gate refuses is replaced by the refusal."""
    from langchain_core.messages import AIMessage
    from langgraph.graph import START, MessagesState, StateGraph

    def reply_gate(state):
        last = state["messages"][-1]
        text = last.content if isinstance(last.content, str) else json.dumps(last.content)
        try:
            reply = json.loads(text)
        except ValueError:
            reply = text
        ok, why = gate.reply(conv.agent, reply)
        if not ok:
            refused = f"the reply of {conv.agent} did not pass the gate: {why}"
            return {"messages": [AIMessage(content=refused, name=conv.agent, id=last.id)]}
        caller.hand_back(conv, reply, form)
        return {"messages": []}

    g = StateGraph(MessagesState)
    g.add_node("work", agent)
    g.add_node("reply_gate", reply_gate)
    g.add_edge(START, "work")
    g.add_edge("work", "reply_gate")
    return g.compile(name=conv.agent)
