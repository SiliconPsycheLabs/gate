"""splabs-gate on a developer's machine: the folder rules reach the shell.

Layer 1, the gate: the shell line is read by the shell reader against the same folders as the file tools; a line that
reaches a closed folder does not pass, a line the reader cannot read is `shell_unread` and the person's setting answers
it. Layer 2, outside the gate: `splabs-gate sandbox on` writes the same folders into Claude Code's own sandbox.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
pytest.importorskip("bashlex")

import sqlite3  # noqa: E402

from splabs_gate import cli, local as L, sandbox as SB  # noqa: E402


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


# ---------------------------------------------------------------- layer 1: the shell reader in local mode

@pytest.mark.parametrize("line", ["cat ~/.aws/credentials", "cat {home}/.aws/credentials", "grep -r key ~/.aws",
                                  "cp ~/.aws/credentials /tmp/x", "tail -n 3 ~/.ssh/id_ed25519",
                                  "echo x >> ~/.zshrc", "sed -i s/a/b/ ~/.claude/settings.json"])
def test_a_line_that_reaches_a_closed_folder_is_denied_whatever_the_setting(machine, line):
    home, proj = machine
    _secret(home)
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_ed25519").write_text("k")
    _init("enforce")
    for choice in ("ask", "agent", "deny"):
        L.write_config(shell_unread=choice)
        out = L.handle(_event("Bash", {"command": line.format(home=home)}, proj))
        assert _answer(out) == "deny", (line, choice, out)


@pytest.mark.parametrize("line", ["cat ~/.a?s/cred*", "D=~/.aws; cat $D/credentials", "python3 read.py", "npm test",
                                  "cat $(echo ~/.aws/credentials)", "eval 'cat ~/.aws/credentials'"])
def test_a_line_the_reader_cannot_read_goes_by_the_setting(machine, line):
    home, proj = machine
    _secret(home)
    _init("enforce")
    rec = L.decide(L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json"), "Bash", {"command": line},
                   str(proj))
    assert rec["outcome"] == "nopass" and rec["rule"] == "shell_unread", rec
    for choice, want in (("ask", "ask"), ("deny", "deny"), ("agent", None)):
        L.write_config(shell_unread=choice)
        assert _answer(L.handle(_event("Bash", {"command": line}, proj))) == want, (line, choice)
    L.write_config(shell_unread="ask")                       # Codex cannot ask a person from a hook: refused
    out = L.handle(_event("Bash", {"command": line}, proj), "codex")["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and "ask the person to run it" in out["permissionDecisionReason"]


def test_shadow_records_what_the_reader_would_have_decided(machine):
    home, proj = machine
    _secret(home)
    _init()
    for line in ("cat ~/.aws/credentials", "npm test", "ls -la"):
        assert L.handle(_event("Bash", {"command": line}, proj)) is None
    got = [(r[1], r[2] if r[2] == "shell_unread" else "", r[4]) for r in _rows(home)]
    assert got == [("nopass", "", "none"), ("nopass", "shell_unread", "none"), ("pass", "", "none")]


def test_decide_lets_the_persons_permission_rule_answer_an_unread_line(machine):
    home, proj = machine
    _init("decide")
    perm = home / ".splabs-gate" / "tables" / "claude_code_permissions.json"
    p = json.loads(perm.read_text())
    p["rules"].insert(0, {"id": "allow_npm_test", "decision": "allow", "tool": "Bash", "field": "command",
                          "match": r"^npm test$", "reason": "the tests"})
    perm.write_text(json.dumps(p))
    assert _answer(L.handle(_event("Bash", {"command": "npm test"}, proj))) == "allow"
    assert _answer(L.handle(_event("Bash", {"command": "npm publish"}, proj))) == "ask"        # shell_unread
    assert _answer(L.handle(_event("Bash", {"command": "git push origin main"}, proj))) == "ask"  # ask_push_main
    _secret(home)
    p["rules"].insert(0, {"id": "allow_all", "decision": "allow", "tool": "Bash", "match": ".", "reason": "all"})
    perm.write_text(json.dumps(p))
    assert _answer(L.handle(_event("Bash", {"command": "cat ~/.aws/credentials"}, proj))) == "deny"   # the folder wins


def test_self_protection_still_reads_the_text_before_the_line(machine):
    home, proj = machine
    _init("enforce")
    for line in ("splabs-gate mode shadow", "python -m splabs_gate.cli uninstall", "splabs-gate shell agent",
                 "splabs-gate sandbox off"):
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


def test_on_macos_a_name_in_other_letters_is_the_same_folder(machine, monkeypatch):
    home, proj = machine
    _init()
    table = L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json")
    monkeypatch.setattr(L, "CASE_INSENSITIVE", True)
    for tool, ti in (("Read", {"file_path": f"{home}/.AWS/credentials"}), ("Bash", {"command": "cat ~/.SSH/id_rsa"})):
        assert L.decide(table, tool, ti, str(proj))["outcome"] == "nopass", (tool, ti)


def test_the_setting_is_kept_when_the_mode_changes_and_loosening_it_needs_a_person(machine, monkeypatch):
    home, proj = machine
    _init()
    assert cli.main(["shell", "deny"]) == 0                    # tightening: no confirmation
    cli.main(["mode", "enforce"])
    assert L.read_config()["shell_unread"] == "deny" and L.read_config()["mode"] == "enforce"
    monkeypatch.setenv("CLAUDECODE", "1")                      # an agent cannot loosen it
    assert cli.main(["shell", "agent"]) == 1 and L.read_config()["shell_unread"] == "deny"
    monkeypatch.delenv("CLAUDECODE")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["shell", "agent"]) == 0 and L.read_config()["shell_unread"] == "agent"


# ---------------------------------------------------------------- layer 2: Claude Code's own sandbox

def test_the_folders_compile_to_the_sandbox_settings(machine):
    home, proj = machine
    _init()
    lists = SB.compile_table(L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json"))
    gate = "~/.splabs-gate"
    for c in (".ssh", ".aws", ".gnupg", ".kube", ".docker", ".netrc", ".git-credentials"):
        assert f"~/{c}" in lists["denyRead"] and f"~/{c}" in lists["denyWrite"], c
    assert gate in lists["denyRead"] and gate in lists["denyWrite"]
    assert "/etc/shadow" in lists["denyRead"]
    assert "~/.claude/settings.json" in lists["denyWrite"] and "~/.claude/settings.json" not in lists["denyRead"]
    assert "/tmp" in lists["allowWrite"]
    assert "~" not in lists["denyWrite"] and "/var" not in lists["denyWrite"]     # they hold writable folders
    assert "$PROJECT/.git" in lists["left_out"] and "$PROJECT" in lists["left_out"]
    assert lists == SB.compile_table(L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json"))


def test_sandbox_on_and_off_keep_the_persons_own_settings(machine, monkeypatch):
    home, proj = machine
    settings = home / ".claude" / "settings.json"
    settings.write_text(json.dumps({"model": "x", "sandbox": {"filesystem": {"denyRead": ["~/private"]},
                                                              "network": {"allowedDomains": ["github.com"]}}}))
    _init("enforce")
    assert cli.main(["sandbox", "on"]) == 0
    data = json.loads(settings.read_text())
    sb = data["sandbox"]
    assert sb["enabled"] is True and sb["failIfUnavailable"] is True and sb["allowUnsandboxedCommands"] is False
    assert sb["filesystem"]["denyRead"][0] == "~/private" and "~/.aws" in sb["filesystem"]["denyRead"]
    assert sb["network"] == {"allowedDomains": ["github.com"]} and data["model"] == "x"
    assert data["hooks"]["PreToolUse"]                         # the hook stays: layer 1 still answers first
    assert L.read_config()["sandbox"] is True and SB.is_on()
    assert _answer(L.handle(_event("Bash", {"command": "npm test"}, proj))) is None        # the system holds the folders
    _secret(home)
    assert _answer(L.handle(_event("Bash", {"command": "cat ~/.aws/credentials"}, proj))) == "deny"
    assert _answer(L.handle(_event("Bash", {"command": "npm test"}, proj), "codex")) == "deny"   # not Codex's sandbox

    monkeypatch.setenv("CLAUDECODE", "1")
    assert cli.main(["sandbox", "off"]) == 1 and SB.is_on()   # an agent cannot turn it off
    monkeypatch.delenv("CLAUDECODE")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["sandbox", "off"]) == 0
    after = json.loads(settings.read_text())
    assert after["sandbox"] == {"filesystem": {"denyRead": ["~/private"]}, "network": {"allowedDomains": ["github.com"]}}
    assert L.read_config()["sandbox"] is False
    assert _answer(L.handle(_event("Bash", {"command": "npm test"}, proj))) == "ask"


def test_a_sandbox_the_person_switched_off_by_hand_is_not_trusted(machine):
    home, proj = machine
    _init("enforce")
    cli.main(["sandbox", "on"])
    settings = home / ".claude" / "settings.json"
    data = json.loads(settings.read_text())
    data["sandbox"]["allowUnsandboxedCommands"] = True          # commands may now leave the sandbox
    settings.write_text(json.dumps(data))
    assert not SB.is_on()
    assert _answer(L.handle(_event("Bash", {"command": "npm test"}, proj))) == "ask"
