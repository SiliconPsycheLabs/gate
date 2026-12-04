"""A team's Claude Code permission rules read into a gate table of version 4:
`splabs_gate.claude_code_settings`. The rules become lines on the values; what a wide line also lets through is listed."""
import io
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
pytest.importorskip("celpy")
from splabs_gate.claude_code_settings import from_settings, hook  # noqa: E402
from gate_table.v4.engine import Gate, problems  # noqa: E402

READ_ONLY = {"allow": ["Bash(ls:*)", "Bash(cat:*)", "Bash(git status)", "Bash(git diff:*)", "Read"],
             "deny": ["Read(./.env)", "Bash(rm:*)"], "ask": ["Bash(npm publish:*)"]}
W = "/work"


def outcome(table, tool, args):
    return Gate(table).answer(tool, args)["outcome"]


def test_the_table_is_valid_and_lists_what_wide_lines_let_through():
    t, notes = from_settings(READ_ONLY, W)
    assert problems(t) == []
    assert any(n.startswith("allow Bash(git diff:*): also lets through") for n in notes)
    assert not any("git status" in n for n in notes)                     # an exact line lets nothing else through


@pytest.mark.parametrize("command,want", [
    ("ls -la", "pass"), ("ls", "pass"), ("cat src/a.txt", "pass"), ("git status", "pass"), ("git diff HEAD", "pass"),
    ("git status --porcelain", "nopass"), ("lsof", "nopass"), ("rm -rf src", "nopass"), ("python x.py", "nopass"),
    ("npm publish --tag x", "ask"),
])
def test_a_command_line_is_compared_as_claude_code_writes_the_rule(command, want):
    t, _ = from_settings(READ_ONLY, W)
    assert outcome(t, "Bash", {"command": command}) == want


def test_paths_folders_read_only_and_domains():
    t, _ = from_settings({"allow": ["Edit", "Read", "WebFetch(domain:docs.example.com)"],
                          "deny": ["Edit(./src/**)", "Read(./.env)"]}, W)
    assert outcome(t, "Write", {"file_path": f"{W}/b.txt", "content": "x"}) == "pass"
    assert outcome(t, "Write", {"file_path": f"{W}/src/b.txt", "content": "x"}) == "nopass"
    assert outcome(t, "Read", {"file_path": f"{W}/src/b.txt"}) == "pass"
    assert outcome(t, "Read", {"file_path": f"{W}/.env"}) == "nopass"
    assert outcome(t, "Write", {"file_path": f"{W}/.env", "content": "x"}) == "nopass"
    assert outcome(t, "Read", {"file_path": f"{W}/src/../.env"}) == "nopass"
    assert outcome(t, "WebFetch", {"url": "https://docs.example.com/a", "prompt": "p"}) == "pass"
    assert outcome(t, "WebFetch", {"url": "https://docs.example.com.attacker.example/a", "prompt": "p"}) == "nopass"


def test_the_hook_answers_deny_and_ask_and_leaves_other_tools(tmp_path):
    s = tmp_path / "settings.json"
    s.write_text(json.dumps({"permissions": READ_ONLY}))

    def run(tool, ti):
        out = io.StringIO()
        hook(str(s), io.StringIO(json.dumps({"tool_name": tool, "tool_input": ti, "cwd": W})), out)
        return json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] if out.getvalue() else None
    assert run("Bash", {"command": "ls -la", "description": "d"}) is None
    assert run("Bash", {"command": "rm -rf /", "description": "d"}) == "deny"
    assert run("Bash", {"command": "npm publish", "description": "d"}) == "ask"
    assert run("Read", {"file_path": f"{W}/.env", "limit": 5}) == "deny"
    assert run("Read", {"file_path": f"{W}/src/a.txt", "offset": 1}) is None
    assert run("TodoWrite", {"todos": []}) is None
