"""The OpenClaw starter rules table: it validates, and the engine decides OpenClaw tool calls as the plugin
sends them (`{"arguments": <the tool's params>}` under the door named like the tool)."""
import json
from pathlib import Path

import pytest

pytest.importorskip("celpy")

from gate_table.engine import Gate
from gate_table.manager import readers
from gate_table.validate import load_table, never_pass, problems

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "splabs_gate" / "openclaw_plugin"
TABLE = PLUGIN / "tables" / "openclaw_starter.json"


@pytest.fixture(scope="module")
def gate():
    return Gate(load_table(TABLE), readers=readers())


def call(gate, tool, **params):
    return gate.decide(tool, {"arguments": params}, None)


def test_the_table_validates():
    t = load_table(TABLE)
    assert problems(t) == []
    assert never_pass(t) == {}


@pytest.mark.parametrize("tool,params", [
    ("exec", {"command": "ls -la", "workdir": "/tmp"}),
    ("exec", {"command": "git status", "elevated": False}),
    ("read", {"path": "notes.md"}),
    ("write", {"path": "out.txt", "content": "x"}),
    ("web_fetch", {"url": "https://example.org/a"}),
    ("browser", {"action": "snapshot"}),
    ("browser", {"action": "navigate", "url": "http://localhost:3000"}),
    ("message", {"action": "send", "to": "+491234", "message": "hi"}),
    ("automations", {"action": "list"}),
])
def test_what_passes(gate, tool, params):
    assert call(gate, tool, **params) is None


@pytest.mark.parametrize("tool,params,why", [
    ("exec", {"command": "rm -rf /", "elevated": True}, "elevated"),
    ("web_fetch", {"url": "file:///etc/passwd"}, "http"),
    ("web_fetch", {}, "http"),
    ("browser", {"action": "navigate", "url": "javascript:alert(1)"}, "http"),
    ("gateway", {"action": "config.apply"}, "gateway"),
    ("plugins", {"action": "disable", "id": "splabs-gate"}, "plugins"),
    ("some_unknown_tool", {"x": 1}, ""),
])
def test_what_does_not_pass(gate, tool, params, why):
    reason = call(gate, tool, **params)
    assert isinstance(reason, str) and reason
    assert why in reason


def test_the_same_call_gets_the_same_answer(gate):
    answers = {call(gate, "exec", command="ls", elevated=True) for _ in range(20)}
    assert len(answers) == 1


def test_plugin_files_agree():
    manifest = json.loads((PLUGIN / "openclaw.plugin.json").read_text())
    package = json.loads((PLUGIN / "package.json").read_text())
    entry = (PLUGIN / "index.js").read_text()
    assert f'id: "{manifest["id"]}"' in entry
    assert package["openclaw"]["extensions"] == ["./index.js"]
    assert manifest["configSchema"]["additionalProperties"] is False
    assert manifest["uiHints"]["token"]["sensitive"] is True
