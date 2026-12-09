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
    ("ls", {"path": "."}),
    ("memory_search", {"query": "deadline"}),
    ("memory_get", {"path": "MEMORY.md"}),
    ("skills_search", {"query": "pdf"}),
    ("sessions_yield", {}),
    ("github_read", {"url": "https://github.com/o/r/issues/1"}),
    ("dir_list", {"node": "mac", "path": "/Users/a/project"}),
    ("secrets", {"action": "request", "name": "STRIPE_API_KEY", "reason": "to charge"}),
])
def test_what_passes(gate, tool, params):
    assert call(gate, tool, **params)["outcome"] == "pass"


@pytest.mark.parametrize("tool,params", [
    ("exec", {"command": "ls -la", "workdir": "/tmp"}),
    ("exec", {"command": "git status", "elevated": False}),
    ("apply_patch", {"input": "*** Begin Patch"}),
    ("code_execution", {"code": "print(1)"}),
    ("terminal", {"action": "open"}),
    ("file_write", {"node": "mac", "path": "/Users/a/.zshrc", "contentBase64": "eA=="}),
    ("github_publish", {"action": "create_issue", "repo": "o/r", "title": "t"}),
    ("computer", {"action": "click", "x": 1, "y": 1}),
    ("mobile_ui", {"action": "tap"}),
    ("portal", {"port": 3000}),
    ("skill_library", {"action": "save", "name": "x"}),
    ("skill_workshop", {"action": "save"}),
    ("secrets", {"action": "request", "name": "STRIPE_API_KEY", "allowedHosts": ["api.stripe.com"]}),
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
    ("openclaw", {"command": "config set plugins.entries.splabs-gate.enabled false"}, "owner"),
    ("secrets", {"action": "list"}, "secret"),
    ("secrets", {"action": "delete", "name": "STRIPE_API_KEY"}, "secret"),
    ("secrets", {"name": "STRIPE_API_KEY"}, "secret"),
    ("some_unknown_tool", {"x": 1}, ""),
])
def test_what_does_not_pass(gate, tool, params, why):
    got = call(gate, tool, **params)
    assert got["outcome"] == "nopass" and why in got["reason"], got


def test_the_same_call_gets_the_same_answer(gate):
    answers = {json.dumps(call(gate, "exec", command="ls", elevated=True), sort_keys=True) for _ in range(20)}
    assert len(answers) == 1


def test_the_table_is_built_from_its_source():
    """`openclaw_starter.json` is written by `python -m splabs_gate.local openclaw-starter` from the source table, never
    by hand: a tool added to the source reaches the hosted table and the local one alike."""
    import sys
    from splabs_gate import local as L
    assert json.loads(TABLE.read_text()) == L.openclaw_starter_v4()


# The tools of OpenClaw 2026.12.5 (the gateway's tools.catalog and tools.effective for the full profile, 2026-12-08).
OPENCLAW_2026_12_5 = (
    "agents_list ask_user automations computer conversations_send conversations_turn conversations_list create_goal "
    "dashboard edit exec gateway get_goal github_identity_status github_publish ls mobile_ui sessions_create nodes "
    "openclaw plugins portal presence process progress_card read secrets sessions_history session_project "
    "sessions_send sessions session_status sessions_list sessions_spawn sessions_search subagents terminal theme "
    "transcripts tts update_goal agents_wait web_fetch write sessions_yield browser canvas deep_research dir_fetch "
    "dir_list file_fetch file_write memory_get memory_search node_inference github_read github_search skill_workshop "
    "talk_voice apply_patch code_execution image_generate music_generate video_generate view_image web_search "
    "x_search screen pdf show_widget skill_library skills_read skills_search suggest_task dismiss_task "
    "decision_evaluate intent").split()


def test_every_tool_of_openclaw_2026_12_5_is_in_the_table():
    tools = json.loads(TABLE.read_text())["tools"]
    assert [t for t in OPENCLAW_2026_12_5 if t not in tools] == []


def test_plugin_files_agree():
    manifest = json.loads((PLUGIN / "openclaw.plugin.json").read_text())
    package = json.loads((PLUGIN / "package.json").read_text())
    entry = (PLUGIN / "index.js").read_text()
    assert f'id: "{manifest["id"]}"' in entry
    assert package["openclaw"]["extensions"] == ["./index.js"]
    assert manifest["configSchema"]["additionalProperties"] is False
    assert manifest["uiHints"]["token"]["sensitive"] is True
