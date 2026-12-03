"""The gate's local MCP server: read the rules and the log, propose a change.

    <python> -m splabs_gate.local_mcp            (stdio; `splabs-gate init` registers it with Claude Code and Codex)

Five tools, for the `/gate` skill:
  list_rules        one agent's rules: folders, tools in the menu, closed tools, blocked shell texts, permission rules
  explain_decision  a decision from the log, the table entry that decided it, the operation that would change it
  propose_rule      a change as operations (`splabs_gate.proposals`): validated, replayed on the log, saved
  replay            what a saved proposal would have changed in the log
  apply             changes nothing: it tells the agent the command the person runs in their own terminal

No tool changes a rule. The agent may word a rule and show its effect; the person applies it, outside the agent.
The protocol is `splabs_gate.mcp_server` (standard library), over newline-delimited JSON-RPC on stdin and stdout.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys

from . import local as L
from . import proposals as P
from .mcp_server import Server, Tool, ToolError

AGENT = {"type": "string", "enum": list(L.AGENTS), "description": "the agent whose rules: claude-code, codex or openclaw"}
OPS_DOC = (
    "Operations (a list, applied in order): "
    '{"op":"folder","path":P,"read":bool,"write":bool,"delete":bool} sets the rights on a folder or file (a relative '
    'path is inside the project, ~ is home); {"op":"remove_folder","path":P}; {"op":"close_tool","tool":T,'
    '"reason":R}; {"op":"open_tool","tool":T}; {"op":"block_text","texts":[...],"reason":R}: a shell line holding '
    'any text (8 characters or more) does not pass; {"op":"unblock_text","texts":[...]}; {"op":"permission",'
    '"rule":{"id","decision":"allow|deny|ask","tool","field","match" (regex),"unless","reason"}} checked first; '
    '{"op":"remove_permission","id":I}. The gate\'s own protection is not loosened through a proposal.')

INSTRUCTIONS = (
    "The splabs-gate tools read the rules of the deterministic gate in front of this agent and propose changes. "
    "A proposal never takes effect by itself: the person applies it in their own terminal with "
    "`splabs-gate apply <id>`, after reading what it changes. Never ask the person to type yes in the chat, and never "
    "edit the gate's files yourself (they are closed to you).")


def _agent(args: dict) -> str:
    return args.get("agent") or os.environ.get("SPLABS_GATE_AGENT") or "claude-code"


def _wrap(fn):
    async def run(args: dict):
        try:
            return fn(args)
        except P.ProposalError as e:
            raise ToolError(str(e))
        except FileNotFoundError:
            raise ToolError("splabs-gate is not set up on this machine: the person runs `splabs-gate init`")
    return run


def _list_rules(args):
    return P.rules_summary(_agent(args))


def _explain(args):
    return P.explain(args.get("id"), args.get("agent"))


def _propose(args):
    return P.propose(_agent(args), args.get("ops"), args.get("why", ""))


def _replay(args):
    pv = P.preview(str(args.get("proposal_id", "")))
    return {"proposal": pv["proposal"]["id"], "changes": pv["changes"], "replay": pv["replay"]}


def _apply(args):
    pid = str(args.get("proposal_id", ""))
    P.load(pid)                                      # an unknown id is an error the agent reads
    return (f"Not applied: a rule change is applied by the person, not the agent. Ask them to run, in their own "
            f"terminal:\n\n    splabs-gate apply {pid}\n\nIt shows what changes and asks them to confirm there. "
            "Do not ask them to confirm in this conversation.")


TOOLS = [
    Tool("list_rules", "The gate's rules for one agent: folders and their rights, tools in the menu, closed tools, "
         "texts a shell line may not hold, permission rules (allow, deny, ask), pending proposals.",
         {"type": "object", "properties": {"agent": AGENT}}, _wrap(_list_rules), title="List the gate's rules"),
    Tool("explain_decision", "Why the gate decided a call: the decision from the local log, the table entry that "
         "decided it, and the operation that would change it. Without an id: the last ten calls that did not pass.",
         {"type": "object", "properties": {"id": {"type": "integer", "description": "the decision's id in the log"},
                                           "agent": AGENT}},
         _wrap(_explain), title="Explain a decision"),
    Tool("propose_rule", "Propose a change to one agent's rules. It is checked with the gate's validator and "
         "replayed on the decisions already in the log (which calls it would stop or let through), then saved as a "
         "proposal the person applies in their own terminal. Nothing changes until then. " + OPS_DOC,
         {"type": "object", "required": ["ops"],
          "properties": {"agent": AGENT, "ops": {"type": "array", "items": {"type": "object"}},
                         "why": {"type": "string", "description": "the person's request, in their words"}}},
         _wrap(_propose), title="Propose a rule change", read_only=False),
    Tool("replay", "What a saved proposal would change, applied to today's rules, and which past calls in the log "
         "it would answer differently.",
         {"type": "object", "required": ["proposal_id"], "properties": {"proposal_id": {"type": "string"}}},
         _wrap(_replay), title="Replay a proposal"),
    Tool("apply", "Does not apply anything: returns the command the person runs in their own terminal to apply a "
         "proposal after reading it. The agent cannot apply a rule change.",
         {"type": "object", "required": ["proposal_id"], "properties": {"proposal_id": {"type": "string"}}},
         _wrap(_apply), title="How to apply a proposal"),
]


def server() -> Server:
    from . import __version__
    return Server("splabs-gate", __version__, tools=TOOLS, instructions=INSTRUCTIONS)


def serve(stdin=None, stdout=None) -> None:
    """Newline-delimited JSON-RPC on stdin and stdout, one message per line, until stdin closes."""
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    srv = server()
    loop = asyncio.new_event_loop()
    try:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                answer = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "the line is not JSON"}}
            else:
                answer = loop.run_until_complete(srv.handle(msg))
            if answer is not None:
                stdout.write(json.dumps(answer, ensure_ascii=False) + "\n")
                stdout.flush()
    finally:
        loop.close()


if __name__ == "__main__":
    serve()
