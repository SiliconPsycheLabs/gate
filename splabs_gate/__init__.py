"""splabs_gate: connect an agent to the gate (the table engine at /api/gate/table/v1).

Every action an agent is about to take is sent to the gate before it runs; the answer is passes, or does not pass
with a fixed reason the agent reads. The adapters here only carry actions to the gate and answers back: they hold no
rule (the rules are the account's tables, kept and published in the console at /gate/console).

    from splabs_gate import Gate
    gate = Gate(table="crm_agent", session="ticket-4711", agent="support-bot")
    d = gate.decide("send_mail", {"to": "x@acme.example", "subject": "..."})
    if d.passes: ...run it...; gate.ran(d)
    else: tell the agent d.reason

Adapters: `splabs_gate.mcp_proxy` (any MCP client: Claude Desktop, Cursor, Windsurf, ...), `splabs_gate.openai`
(function calling of OpenAI and of every server that speaks its API: vLLM, Ollama, ...), `splabs_gate.guard` (a
decorator for any Python function an agent calls), `splabs_gate.langchain` (LangChain and LangGraph tools),
`splabs_gate.openai_agents` (the OpenAI Agents SDK), `splabs_gate.claude_agent_sdk` (the Claude Agent SDK, through its
`PreToolUse` hook, subagents included), `splabs_gate.crewai` (CrewAI). Each framework is imported only by its own
adapter. For the company's side, `splabs_gate.sender` sends an action with the objects it is about
(`POST /manager/action`) and keeps actions on the same record in order, and `splabs_gate.soctalk` puts the gate
between SocTalk (an open source AI SOC) and the systems it acts on.
"""
# The names below load on first use (PEP 562), so a program that needs one module of the package, such as the local
# hook `splabs_gate.local` that Claude Code starts before every tool call, does not pay for the HTTP client.
_FROM_CLIENT = ("Decision", "DuplicateKey", "Gate", "GateUnreachable", "loads_once")


def __getattr__(name):
    import importlib                            # `from . import x` here would call this function again
    if name in _FROM_CLIENT:
        return getattr(importlib.import_module(".client", __name__), name)
    if name in ("openai", "openai_tools"):     # function calling (OpenAI, vLLM, Ollama ...)
        return importlib.import_module(".openai", __name__)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(list(globals()) + list(_FROM_CLIENT) + ["openai_tools"])


__all__ = ["Gate", "Decision", "GateUnreachable", "DuplicateKey", "loads_once"]
__version__ = "0.1.0"
