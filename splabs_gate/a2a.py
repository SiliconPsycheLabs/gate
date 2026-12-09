"""Agents of different owners talking over A2A (the Agent2Agent protocol), behind the gate version 4. Standard library
only: it works on a message's `metadata` as a mapping; `a2a-sdk` is not imported.

The sending side:

    d = gate.decide(conv, "handoff", {"agent": "partner-billing"})      # the handing, decided first
    metadata = outgoing(conv)                                          # put into the A2A Message's metadata
    ... send the message; on the answer:
    ok, why = gate.reply("partner-billing", answer)                    # the reply gate, before the agent reads it

The receiving side, in its AgentExecutor:

    caller = who_is_calling(context)                                    # from ITS auth, never from the message
    conv = incoming(context.metadata or message.metadata, caller=caller, grants=GRANTS, me="billing",
                    task=TASKS["billing"])
    d = gate.decide(conv, "pay", {...}, objects={"actor": caller})     # who acts: the caller it authenticated

`caller` is who the receiving side authenticated (a token it issued, a certificate), never a name the message gives.
The gate version 4 reads no chain and no task (its table format removed the task contract and delegation): the
action reaches the rules with who acts and the company's records, nothing else. So the receiving side sends the authenticated caller as
`actor` (the company's word) and writes what each caller may ask as lines on `principal.actor` in its table (or keeps
one table per caller); a caller its table does not name gets nothing. `incoming` builds, for the receiving side's own records, the
chain the message carries joined below that caller's grant (`grants[caller]`, nothing for a caller it does not list);
the chain is the sender's word, and nothing of it is sent to the gate.
"""
from __future__ import annotations

from typing import Mapping, Optional

from .delegation import Conversation

CHAIN = "splabs.gate/chain"


def outgoing(conv: Conversation) -> dict:
    """The metadata to send with an A2A message from the agent of `conv`: its chain and itself, for the receiving
    side's records (its gate does not read it)."""
    return {CHAIN: conv.chain + [{"agent": conv.agent, "task": conv.task}]}


def incoming(metadata: Optional[Mapping], caller: Optional[str], grants: Mapping[str, dict], me: str, task: dict,
             run: Optional[str] = None) -> Conversation:
    """The record of `me`, called over A2A by `caller` (authenticated by the receiving side). The chain stays in the
    record: `ChainGate.decide` sends who acts (pass `objects={"actor": caller}`) and nothing of the chain."""
    meta = dict(metadata or {})
    sent = meta.get(CHAIN)
    sent = [dict(link) for link in sent if isinstance(link, dict)] if isinstance(sent, list) else []
    grant = grants.get(caller) if caller else None
    # the receiving side's grant comes first: it bounds everything after it, whatever the sender wrote. Each link must
    # name the next among the agents it may call: the sender's links are joined to that order here,
    # which widens nothing, since the agent called holds the intersection of every link (rule 29).
    links = [{"agent": f"caller:{caller or 'unknown'}", "task": dict(grant) if isinstance(grant, dict) else {}}] + sent
    for i, link in enumerate(links):           # the agents a link may call narrow down the chain too: each link names
        below = [str(x.get("agent")) for x in links[i + 1:]] + [me]     # every agent below it, and the grant no other
        held = dict(link.get("task")) if isinstance(link.get("task"), dict) else {}
        held["agents"] = below if i == 0 else list(dict.fromkeys([*(held.get("agents") or []), *below]))
        link["task"] = held
    chain = links
    return Conversation(me, task, chain, run=run)
