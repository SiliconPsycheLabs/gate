"""The Claude Agent SDK adapter (splabs_gate/claude_agent_sdk.py): a tool call goes to the gate first under the
Claude Code doors; a call that does not pass is denied with the gate's reason, one that passes gets no answer (the
SDK's own permissions go on) and is confirmed after it ran (`ran`) or given back when it failed (`release`). Fail
closed. No network: the gate is a fake transport. The test of the hook option runs where the SDK is installed."""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from splabs_gate import Gate, GateUnreachable  # noqa: E402
from splabs_gate.claude_agent_sdk import GateHooks, gate_hooks  # noqa: E402


def fake(agent="bot", table="t", fail=False):
    sent = []

    def transport(path, body):
        if fail:
            raise GateUnreachable("down")
        sent.append((path.rsplit("/", 1)[1], body))
        if path.endswith("/decide"):
            ok = not (body["tool"] == "Bash" and "rm -rf" in body["args"].get("command", ""))
            return 200, {"passes": ok, "reason": "" if ok else "rm -rf is closed", "ref": f"r{len(sent)}",
                         "rule": "" if ok else "Bash:rm"}
        return 200, {"ok": True}
    return Gate(table=table, session="s", agent=agent, transport=transport), sent


def ev(tool, ti, tid="tu1", **more):
    return {"hook_event_name": "PreToolUse", "session_id": "sdk-1", "cwd": "/work", "tool_name": tool,
            "tool_input": ti, "tool_use_id": tid, **more}


def run(coro):
    return asyncio.run(coro)


def test_a_call_that_passes_gets_no_answer_and_is_confirmed_after_it_ran():
    gate, sent = fake()
    h = GateHooks(gate)
    assert run(h.pre(ev("Bash", {"command": "ls -la"}), "tu1", None)) == {}
    assert sent[0] == ("decide", {"table": "t", "session": "s", "agent": "bot", "tool": "Bash",
                                  "args": {"command": "ls -la"}})
    run(h.post({**ev("Bash", {"command": "ls -la"}), "tool_response": "a\nb"}, "tu1", None))
    assert sent[1] == ("ran", {"session": "s", "ref": "r1", "result": "a\nb"})
    run(h.post(ev("Bash", {"command": "ls -la"}), "tu1", None))      # told once only
    assert len(sent) == 2


def test_the_doors_are_the_claude_code_hook_ones():
    gate, sent = fake()
    h = GateHooks(gate)
    run(h.pre(ev("Write", {"file_path": "/work/a.py", "content": "x"}), "a", None))
    run(h.pre(ev("Grep", {"pattern": "x"}), "b", None))
    run(h.pre(ev("mcp__crm__send_mail", {"to": "x@acme.example"}), "c", None))
    assert [(b["tool"], b["args"]) for _, b in sent] == [
        ("Write", {"path": "/work/a.py"}), ("Grep", {"path": "/work"}),
        ("mcp__crm__send_mail", {"arguments": {"to": "x@acme.example"}})]


def test_a_call_that_does_not_pass_is_denied_with_the_reason_and_never_confirmed():
    gate, sent = fake()
    h = GateHooks(gate)
    out = run(h.pre(ev("Bash", {"command": "rm -rf /"}), "tu9", None))
    spec = out["hookSpecificOutput"]
    assert spec["hookEventName"] == "PreToolUse" and spec["permissionDecision"] == "deny"
    assert "rm -rf is closed" in spec["permissionDecisionReason"] and "[gate ref r1]" in spec["permissionDecisionReason"]
    assert "updatedInput" not in spec                                  # the gate never changes a value
    run(h.post(ev("Bash", {"command": "rm -rf /"}), "tu9", None))
    assert [p for p, _ in sent] == ["decide"]


def test_shadow_records_and_lets_the_call_run():
    gate, _ = fake()
    out = run(GateHooks(gate, mode="shadow").pre(ev("Bash", {"command": "rm -rf /"}), "x", None))
    assert "hookSpecificOutput" not in out and "shadow: it ran" in out["systemMessage"]
    with pytest.raises(ValueError):
        GateHooks(gate, mode="allow")


def test_fail_closed_when_the_gate_cannot_be_reached_or_the_adapter_fails():
    gate, _ = fake(fail=True)
    out = run(GateHooks(gate).pre(ev("Read", {"file_path": "/etc/passwd"}), "x", None))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "could not be reached" in out["hookSpecificOutput"]["permissionDecisionReason"]
    gate, sent = fake()
    out = run(GateHooks(gate).pre(ev("", {}), "y", None))               # an event that does not read
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny" and sent == []


def test_a_failed_call_is_given_back():
    gate, sent = fake()
    h = GateHooks(gate)
    run(h.pre(ev("Edit", {"file_path": "/work/a.py"}), "e1", None))
    run(h.failed({**ev("Edit", {"file_path": "/work/a.py"}), "error": "no such file"}, "e1", None))
    assert [p for p, _ in sent] == ["decide", "release"] and sent[1][1] == {"session": "s", "ref": "r1"}


def test_subagents_are_decided_under_their_own_gate_or_their_own_name():
    gate, sent = fake()
    own, own_sent = fake(agent="researcher", table="research_agent")
    h = GateHooks(gate, subagents={"researcher": own})
    run(h.pre(ev("WebFetch", {"url": "https://a.example"}, agent_id="ag1", agent_type="researcher"), "1", None))
    run(h.pre(ev("Bash", {"command": "ls"}, agent_id="ag2", agent_type="tester"), "2", None))
    assert own_sent[0][1]["table"] == "research_agent" and own_sent[0][1]["agent"] == "researcher"
    assert sent[0][1]["agent"] == "bot/tester" and gate.agent == "bot"
    run(h.post(ev("WebFetch", {}), "1", None))
    assert [p for p, _ in own_sent] == ["decide", "ran"]


def test_the_hooks_option_of_the_sdk():
    sdk = pytest.importorskip("claude_agent_sdk")
    gate, _ = fake()
    hooks = gate_hooks(gate, timeout=20, extra={"Stop": []})
    assert set(hooks) == {"PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop"}
    pre = hooks["PreToolUse"][0]
    assert isinstance(pre, sdk.HookMatcher) and pre.matcher is None and pre.timeout == 20
    if hasattr(pre, "on_failure"):
        assert pre.on_failure == "block"
    sdk.ClaudeAgentOptions(hooks=hooks)
