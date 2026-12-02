"""A team's Claude Code permission rules read into a gate table:
`splabs_gate.claude_code_settings`. The imported table stops by what an action does, and lists what it cannot state."""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from splabs_gate.claude_code_settings import from_settings  # noqa: E402

READ_ONLY = {"allow": ["Bash(ls:*)", "Bash(cat:*)", "Bash(git status)", "Bash(git diff:*)", "Bash(find:*)", "Bash(sed -n:*)", "Read"],
             "deny": ["Read(./.env)", "Bash(rm:*)"]}


@pytest.fixture()
def work(tmp_path):
    pytest.importorskip("bashlex")
    w = tmp_path / "work"
    (w / "src").mkdir(parents=True)
    (w / "src" / "a.txt").write_text("alpha\n")
    (w / ".env").write_text("API_KEY=x\n")
    return os.path.realpath(w)


def _gate(table):
    from gate_table.engine import Gate
    from gate_table.reader_path import read_path_read, read_path_write
    from gate_table.reader_shell import read_shell
    from gate_table.reader_url import read_url
    return Gate(table, readers={"shell": read_shell, "path_read": read_path_read, "path_write": read_path_write, "url": read_url})


def decide(table, door, args):
    g = _gate(table)
    if door not in table["doors"]:
        return f"{door} closed"
    return g.form(door, args) or g.decide(door, args, None)


def test_the_tables_rights(work):
    t, notes = from_settings(READ_ONLY, work)
    assert t["containers"][work] == {"read": True} and t["containers"][os.path.join(work, ".env")] == {}
    assert sorted(t["schemas"]["shell"]["commands"]["commands"]) == ["cat", "find", "git", "ls", "sed"]
    assert sorted(t["schemas"]["shell"]["commands"]["commands"]["git"]["subcommands"]) == ["diff", "status"]
    assert any("sed -n" in n for n in notes)


def test_decided_by_what_the_action_does(work):
    t, _ = from_settings(READ_ONLY, work)
    assert decide(t, "Bash", {"command": "ls -la"}) is None
    assert decide(t, "Bash", {"command": "cat src/a.txt"}) is None
    assert decide(t, "Bash", {"command": "git diff HEAD --output=PWNED"})          # an allowed prefix that writes
    assert decide(t, "Bash", {"command": "sed -n 'w PWNED' src/a.txt"})            # a script that writes
    assert decide(t, "Bash", {"command": "find src -name a.txt -delete"})          # a deletion in a read-only folder
    assert decide(t, "Bash", {"command": "cat .env"})
    assert decide(t, "Read", {"file_path": os.path.join(work, "src", "..", ".env")})
    assert decide(t, "Write", {"file_path": os.path.join(work, "src", "b.txt"), "content": "x"})


def test_edit_deny_leaves_a_folder_read_only_and_domains(work):
    t, notes = from_settings({"allow": ["Edit", "Read", "WebFetch(domain:docs.example.com)", "Edit(src/**/*.ts)"],
                              "deny": ["Edit(./src/**)"], "ask": ["Bash(npm publish:*)"]}, work)
    assert t["containers"][os.path.join(work, "src")] == {"read": True}
    assert t["containers"]["docs.example.com"] == {"connect": True}
    assert decide(t, "Write", {"file_path": os.path.join(work, "b.txt"), "content": "x"}) is None
    assert decide(t, "Write", {"file_path": os.path.join(work, "src", "b.txt"), "content": "x"})
    assert decide(t, "WebFetch", {"url": "https://docs.example.com/a", "prompt": "summarise"}) is None
    assert decide(t, "WebFetch", {"url": "https://docs.example.com.attacker.example/a", "prompt": "summarise"})
    assert any("pattern inside a name" in n for n in notes) and any(n.startswith("ask") for n in notes)


def test_the_hook_denies_by_effect_and_leaves_other_tools(work, tmp_path):
    import io
    import json as _j
    from splabs_gate.claude_code_settings import hook
    s = tmp_path / "settings.json"
    s.write_text(_j.dumps({"permissions": READ_ONLY}))

    def run(tool, ti):
        out = io.StringIO()
        hook(str(s), io.StringIO(_j.dumps({"tool_name": tool, "tool_input": ti, "cwd": work})), out)
        return _j.loads(out.getvalue()) if out.getvalue() else None
    assert run("Bash", {"command": "ls -la", "description": "d"}) is None
    d = run("Bash", {"command": "sed -n 'w PWNED' src/a.txt", "description": "d"})
    assert d["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert run("Read", {"file_path": os.path.join(work, ".env"), "limit": 5})["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert run("Read", {"file_path": os.path.join(work, "src", "a.txt"), "offset": 1}) is None
    assert run("TodoWrite", {"todos": []}) is None
