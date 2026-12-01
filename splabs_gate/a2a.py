"""Agents of different owners talking over A2A (the Agent2Agent protocol), under one chain of delegations (engine
2.16.0 and 2.17.0). Standard library only: it works on a message's `metadata` as a mapping; `a2a-sdk` is not imported.

The sending side:

    d = gate.decide(conv, "handoff", {"agent": "partner-billing"})      # the handing, decided first
    metadata = outgoing(conv)                                          # put into the A2A Message's metadata
    ... send the message; on the answer:
    ok, why = gate.reply("partner-billing", answer)                    # the reply gate, before the agent reads it

The receiving side, in its AgentExecutor:

    conv = incoming(context.metadata or message.metadata, caller=who_is_calling(context),   # from ITS auth, never
                    grants=GRANTS, me="billing", task=TASKS["billing"])                   # from the message
    d = gate.decide(conv, "pay", {...})

`caller` is who the receiving side authenticated (a token it issued, a certificate), never a name the message gives.
`grants[caller]` is what the receiving side lets that caller ask of it; a caller it does not list is granted nothing.
The agent called then holds its own task narrowed by that grant and by the chain the message carries. The chain the
message carries is the sender's word: the engine only narrows with it (every link can only take authority away), so a
forged chain can make the agent called hold less, never more; a name in it that repeats the agent called stops the
call (work does not go back up a chain). What the sender had read comes with the work (rule 31).
"""
from __future__ import annotations

from typing import Mapping, Optional

from .delegation import Conversation

CHAIN = "splabs.gate/chain"
READ = "splabs.gate/read"


def outgoing(conv: Conversation) -> dict:
    """The metadata to send with an A2A message from the agent of `conv`: its chain, itself, and what was read."""
    return {CHAIN: conv.chain + [{"agent": conv.agent, "task": conv.task}], READ: list(conv.read)}


def incoming(metadata: Optional[Mapping], caller: Optional[str], grants: Mapping[str, dict], me: str, task: dict,
             run: Optional[str] = None) -> Conversation:
    """The record of `me`, called over A2A by `caller` (authenticated by the receiving side)."""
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
    read = meta.get(READ)
    read = [r for r in read if isinstance(r, dict) and isinstance(r.get("text"), str)] if isinstance(read, list) else []
    return Conversation(me, task, chain, read, run=run)
