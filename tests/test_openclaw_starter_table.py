"""The OpenClaw starter rules table, a table of the gate version 4: it validates, and the gate decides
OpenClaw tool calls as the plugin sends them (`{"arguments": <the tool's params>}` under the tool named like it). A
shell command, a patch, code to run and the terminal go to a person; `openclaw_starter_source.json` is what the table is
written from, and what `splabs-gate` on a developer's machine starts from."""
import json
from pathlib import Path

import pytest

pytest.importorskip("celpy")
from gate_table.v4.engine import Gate  # noqa: E402
from gate_table.validate import load_table, problems  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "splabs_gate" / "openclaw_plugin"
TABLE = PLUGIN / "tables" / "openclaw_starter.json"


@pytest.fixture(scope="module")
def gate():
    return Gate(load_table(TABLE))


def call(gate, tool, **params):
    return gate.answer(tool, {"arguments": params})


def test_the_table_validates():
    assert problems(load_table(TABLE)) == []


@pytest.mark.parametrize("tool,params", [
    ("read", {"path": "notes.md"}),
    ("write", {"path": "out.txt", "content": "x"}),
    ("web_fetch", {"url": "https://example.org/a"}),
    ("browser", {"action": "snapshot"}),
    ("browser", {"action": "navigate", "url": "http://localhost:3000"}),
    ("message", {"action": "send", "to": "+491234", "message": "hi"}),
    ("automations", {"action": "list"}),
])
def test_what_passes(gate, tool, params):
    assert call(gate, tool, **params)["outcome"] == "pass"


@pytest.mark.parametrize("tool,params", [
    ("exec", {"command": "ls -la", "workdir": "/tmp"}),
    ("exec", {"command": "git status", "elevated": False}),
    ("apply_patch", {"input": "*** Begin Patch"}),
    ("code_execution", {"code": "print(1)"}),
])
def test_what_goes_to_a_person(gate, tool, params):
    assert call(gate, tool, **params)["outcome"] == "ask"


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
    got = call(gate, tool, **params)
    assert got["outcome"] == "nopass" and why in got["reason"], got


def test_the_same_call_gets_the_same_answer(gate):
    answers = {json.dumps(call(gate, "exec", command="ls", elevated=True), sort_keys=True) for _ in range(20)}
    assert len(answers) == 1


def test_plugin_files_agree():
    manifest = json.loads((PLUGIN / "openclaw.plugin.json").read_text())
    package = json.loads((PLUGIN / "package.json").read_text())
    entry = (PLUGIN / "index.js").read_text()
    assert f'id: "{manifest["id"]}"' in entry
    assert package["openclaw"]["extensions"] == ["./index.js"]
    assert manifest["configSchema"]["additionalProperties"] is False
    assert manifest["uiHints"]["token"]["sensitive"] is True
