"""splabs-gate on a developer's machine: the shell line is a string.

The gate reads no shell and keeps no sandbox. A shell line goes to a person unless a line of the table names it: the
person's own permission rules (allow, deny, ask) and the texts that guard the gate's own files are lines on it.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
pytest.importorskip("celpy")

import sqlite3  # noqa: E402

from splabs_gate import cli, local as L  # noqa: E402


@pytest.fixture
def machine(tmp_path, monkeypatch):
    home = tmp_path / "home"
    proj = home / "work" / "app"
    (home / ".claude").mkdir(parents=True)
    proj.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for k in ("SPLABS_GATE_HOME", "CODEX_HOME", "OPENCLAW_CONFIG_PATH", *cli.AGENT_ENV):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.chdir(proj)
    monkeypatch.setattr(cli, "_which", lambda name: None)          # never the machine's real claude/codex/openclaw

    def no_run(argv, **kw):
        raise AssertionError(f"a test ran an outside command: {argv}")
    monkeypatch.setattr(cli, "_run", no_run)
    return home, proj


def _init(mode="shadow"):
    return cli.main(["init", "--mode", mode])


def _event(tool, ti, proj):
    return {"hook_event_name": "PreToolUse", "session_id": "t1", "tool_name": tool, "tool_input": ti, "cwd": str(proj)}


def _rows(home):
    db = sqlite3.connect(str(home / ".splabs-gate" / "gate.db"))
    try:
        return db.execute("SELECT tool, outcome, rule, mode, answered, args FROM decisions ORDER BY id").fetchall()
    finally:
        db.close()


def _secret(home):
    (home / ".aws").mkdir(exist_ok=True)
    (home / ".aws" / "credentials").write_text("aws_secret_access_key = x\n")


def _answer(out):
    return None if out is None else out["hookSpecificOutput"]["permissionDecision"]


@pytest.mark.parametrize("line", ["cat ~/.aws/credentials", "D=~/.aws; cat $D/credentials", "python3 read.py",
                                  "npm test", "ls -la", "cat $(echo ~/.aws/credentials)", "eval 'cat ~/.aws/credentials'"])
def test_every_shell_line_goes_to_a_person(machine, line):
    home, proj = machine
    _secret(home)
    _init("enforce")
    out = L.handle(_event("Bash", {"command": line}, proj))["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "A PERSON CONFIRMS" in out["permissionDecisionReason"], line


def test_shadow_records_that_a_person_would_have_been_asked(machine):
    home, proj = machine
    _init()
    for line in ("cat ~/.aws/credentials", "npm test", "ls -la"):
        assert L.handle(_event("Bash", {"command": line}, proj)) is None
    assert [(r[1], r[2], r[4]) for r in _rows(home)] == [("nopass", "person", "none")] * 3


def test_the_persons_permission_rules_are_lines_of_the_same_table(machine):
    home, proj = machine
    _init("decide")
    perm = home / ".splabs-gate" / "tables" / "claude_code_permissions.json"
    p = json.loads(perm.read_text())
    p["rules"].insert(0, {"id": "allow_npm_test", "decision": "allow", "tool": "Bash", "field": "command",
                          "match": r"^npm test$", "reason": "the tests"})
    perm.write_text(json.dumps(p))
    assert _answer(L.handle(_event("Bash", {"command": "npm test"}, proj))) == "allow"
    assert _answer(L.handle(_event("Bash", {"command": "npm publish"}, proj))) == "ask"
    out = L.handle(_event("Bash", {"command": "git push origin main"}, proj))["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "ask_push_main" in out["permissionDecisionReason"]
    assert _answer(L.handle(_event("Bash", {"command": "rm -rf ~"}, proj))) == "deny"
    p["rules"].insert(0, {"id": "allow_all", "decision": "allow", "tool": "Bash", "field": "command", "match": ".",
                          "reason": "all"})
    perm.write_text(json.dumps(p))       # the person allows every line: every line passes, the gate's own guard holds
    assert _answer(L.handle(_event("Bash", {"command": "cat ~/.aws/credentials"}, proj))) == "allow"
    assert _answer(L.handle(_event("Bash", {"command": "splabs-gate mode shadow"}, proj))) == "deny"


def test_self_protection_reads_the_text_of_the_line(machine):
    home, proj = machine
    _init("enforce")
    for line in ("splabs-gate mode shadow", "python -m splabs_gate.cli uninstall", "sed -i s/a/b/ ~/.splabs-gate/x",
                 "SPLABS-GATE MODE SHADOW"):
        out = L.handle(_event("Bash", {"command": line}, proj))["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny" and "self_protection" in out["permissionDecisionReason"], line


def test_an_earlier_table_is_upgraded_to_read_the_shell_unless_the_person_turned_it_off(machine):
    home, proj = machine
    _init()
    path = home / ".splabs-gate" / "tables" / "claude_code.json"
    t = json.loads(path.read_text())
    for k in ("language", "arg"):
        t["doors"]["Bash"].pop(k)                            # a table written before the shell was read
    path.write_text(json.dumps(t))
    assert "claude_code.json" in L.upgrade_tables()
    up = json.loads(path.read_text())
    assert up["doors"]["Bash"]["language"] == "shell" and up["version"] == t["version"] + 1
    up["doors"]["Bash"].pop("language")
    up["doors"]["Bash"].pop("arg")
    up["doors"]["Bash"]["shell_reader"] = "off"
    path.write_text(json.dumps(up))
    assert "claude_code.json" not in L.upgrade_tables()


def test_names_are_compared_in_lower_case_unless_a_folder_asks_for_the_exact_case(machine):
    home, proj = machine
    _init()
    table = L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json")
    for tool, ti in (("Read", {"file_path": f"{home}/.AWS/credentials"}), ("Write", {"file_path": f"{home}/.SSH/x"}),
                     ("Edit", {"file_path": f"{home}/.Claude/Settings.json"}),
                     ("Read", {"file_path": f"{home}/.SPLABS-GATE/gate.db"})):
        assert L.decide(table, tool, ti, str(proj))["outcome"] == "nopass", (tool, ti)
    exact = json.loads(json.dumps(table))
    exact["containers"]["$HOME/.aws"] = {"case": "exact"}      # this folder is matched only as written
    assert L.decide(exact, "Read", {"file_path": f"{home}/.AWS/credentials"}, str(proj))["outcome"] == "pass"
    assert L.decide(exact, "Read", {"file_path": f"{home}/.aws/credentials"}, str(proj))["outcome"] == "nopass"
