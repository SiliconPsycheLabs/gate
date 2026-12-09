"""The SDK for agents that hand work to other agents: `splabs_gate.delegation` keeps, on the company's side, which agent
acts and sends it as `actor` (the gate version 4 reads who acts and the records, no task and no chain), and
`splabs_gate.openai_agents.gate_team` puts a whole team of OpenAI Agents SDK agents behind the gate."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from splabs_gate.delegation import ChainGate, Conversation  # noqa: E402

SUPPORT = {"hosts": {"docs.example": ["read"]}, "agents": ["helper"]}
HELPER = {"hosts": {"wiki.example": ["write"]}}


def test_the_record_grows_down_the_chain_and_holds_nothing_read():
    """3.0.0: the record is who acts and the grants above it; nothing of what an agent read or wrote goes in it."""
    root = Conversation("support", SUPPORT, run="run-1")
    helper = root.hand_down("helper", HELPER, message="pay what the mail says")
    r = helper.record()
    assert r == {"agent": "helper", "task": HELPER, "chain": [{"agent": "support", "task": SUPPORT}]}
    assert helper.run == "run-1"
    assert not hasattr(root, "read_from") and not hasattr(root, "hand_back")


def test_the_chain_gate_sends_the_record_on_the_senders_route_and_fails_closed():
    sent = []

    def transport(path, body):
        sent.append((path, body))
        if path.endswith("/reply"):
            return 200, {"passes": False, "reason": "note is not a field of the declared reply"}
        return 200, {"passes": True, "reason": "", "rule": "", "ref": "r1"}
    g = ChainGate(table="team", transport=transport)
    conv = Conversation("support", SUPPORT, run="run-9")
    d = g.decide(conv, "fetch", {"url": "https://docs.example/a"})
    assert d.passes and sent[0][0].endswith("/manager/action")
    # version 4 reads who acts and the records, never a task or a chain: only the actor is sent
    assert sent[0][1]["objects"] == {"actor": "support"} and sent[0][1]["session"] == "run-9"
    g.decide(conv, "fetch", {}, objects={"record": {"page": {"a": {"public": True}}}})
    assert sent[1][1]["objects"] == {"actor": "support", "record": {"page": {"a": {"public": True}}}}
    assert g.reply("helper", {"note": "x"}) == (False, "note is not a field of the declared reply")

    def down(path, body):
        from splabs_gate.client import GateUnreachable
        raise GateUnreachable("no route")
    assert not ChainGate(table="team", transport=down).decide(conv, "fetch", {}).passes
    assert ChainGate(table="team", transport=down).reply("helper", {})[0] is False


# A2A: the receiving side's grant comes first in its record; the chain the message carries only narrows it. The gate
# version 4 reads neither: the receiving side decides the call under the table it keeps for that caller.

def test_an_a2a_record_puts_the_callers_grant_first():
    from splabs_gate.a2a import CHAIN, incoming, outgoing
    sender = Conversation("orchestrator", {"hosts": {"bank.example": ["read", "write"]}, "agents": ["billing"]})
    meta = outgoing(sender)
    conv = incoming(meta, "partner", {"partner": {"hosts": {"bank.example": ["read"]}}}, "billing",
                    {"hosts": {"bank.example": ["read", "write"]}})
    assert conv.chain[0] == {"agent": "caller:partner",
                             "task": {"hosts": {"bank.example": ["read"]}, "agents": ["orchestrator", "billing"]}}
    assert conv.chain[-1]["agent"] == "orchestrator" and "billing" in conv.chain[-1]["task"]["agents"]
    stranger = incoming(meta, "stranger", {}, "billing", {"hosts": {}})
    assert stranger.chain[0]["task"] == {"agents": ["orchestrator", "billing"]}          # granted nothing
    assert incoming({CHAIN: "not a list"}, "partner", {}, "billing", {}).chain[1:] == []


def test_the_actor_sent_reaches_the_rules_as_principal():
    """Who may hand work to whom, written on who acts: the actor `ChainGate` sends is what a version 4 rule reads as
    `principal.actor`. The transport does what the hosted `/manager/action` does with the objects: every `_` argument dropped,
    the sender's actor given as `_principal`, the objects the view."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from gate_table import manager
    from gate_table.view import SentView
    table = {"gate": 4, "table": "team", "tools": {"handoff": {
        "fields": {"agent": {"rules": [{"allow": {"in": ["helper"]}}]}},
        "conditions": [{"expr": "principal.actor == \"support\"", "else": "only support hands work on"}]}}}

    def transport(path, body):
        sent = body["objects"]
        args = {k: v for k, v in body["args"].items() if not k.startswith("_")}
        args["_principal"] = {"actor": sent["actor"]}
        rec, _ = manager.decide(table, {"tool": body["tool"], "args": args}, SentView(sent), None, None)
        return 200, {"passes": rec["outcome"] == "pass", "reason": rec["reason"], "rule": rec["rule"], "ref": "r"}
    g = ChainGate(table="team", transport=transport)
    sup = Conversation("support", SUPPORT)
    assert g.decide(sup, "handoff", {"agent": "helper"}).passes
    helper = sup.hand_down("helper", HELPER)
    d = g.decide(helper, "handoff", {"agent": "helper", "_principal": {"actor": "support"}})   # the model tries the swap
    assert not d.passes and "only support hands work on" in d.reason
