"""The SDK for agents that hand work to other agents: `splabs_gate.delegation` keeps the
conversation's record the gate reads, and `splabs_gate.openai_agents.gate_team` puts a whole team
of OpenAI Agents SDK agents behind the gate."""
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
    assert sent[0][1]["objects"]["session"]["agent"] == "support" and sent[0][1]["session"] == "run-9"
    assert g.reply("helper", {"note": "x"}) == (False, "note is not a field of the declared reply")

    def down(path, body):
        from splabs_gate.client import GateUnreachable
        raise GateUnreachable("no route")
    assert not ChainGate(table="team", transport=down).decide(conv, "fetch", {}).passes
    assert ChainGate(table="team", transport=down).reply("helper", {})[0] is False


# A2A: the receiving side's grant comes first; the chain the message carries can only narrow.

def test_an_a2a_call_holds_at_most_the_callers_grant():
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
