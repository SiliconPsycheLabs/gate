"""splabs-gate on a developer's machine: init, the local hook, the modes, the gate's own files.

Each test runs in a fresh home folder: nothing outside tmp_path is read or written.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from splabs_gate import cli, local as L  # noqa: E402


@pytest.fixture
def machine(tmp_path, monkeypatch):
    home = tmp_path / "home"
    proj = home / "work" / "app"
    (home / ".claude").mkdir(parents=True)
    proj.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))                     # Windows reads the home folder from here
    monkeypatch.delenv("SPLABS_GATE_HOME", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("OPENCLAW_CONFIG_PATH", raising=False)
    for k in cli.AGENT_ENV:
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


# ---------------------------------------------------------------- init

def test_init_merges_into_existing_settings_with_a_backup_and_is_idempotent(machine, capsys):
    home, _ = machine
    settings = home / ".claude" / "settings.json"
    original = {"permissions": {"allow": ["Bash(npm test:*)"]}, "model": "x",
                "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo mine"}]}]}}
    settings.write_text(json.dumps(original))
    assert _init() == 0
    data = json.loads(settings.read_text())
    assert data["permissions"] == original["permissions"] and data["model"] == "x"
    pre = data["hooks"]["PreToolUse"]
    assert pre[0]["hooks"][0]["command"] == "echo mine"
    assert len(pre) == 2 and L.HOOK_MARK in pre[1]["hooks"][0]["command"] and pre[1]["matcher"] == "*"
    backups = list((home / ".splabs-gate" / "backups").iterdir())
    assert len(backups) == 1 and json.loads(backups[0].read_text()) == original
    for name in ("config.toml", "gate.db", "tables/claude_code.json", "tables/claude_code_permissions.json"):
        assert (home / ".splabs-gate" / name).exists()
    assert L.read_config()["mode"] == "shadow"

    assert _init() == 0                                   # again: nothing changes, no new backup
    assert json.loads(settings.read_text()) == data
    assert len(list((home / ".splabs-gate" / "backups").iterdir())) == 1
    assert "already wired" in capsys.readouterr().out


def test_init_keeps_tables_the_person_edited(machine):
    home, _ = machine
    _init()
    t = home / ".splabs-gate" / "tables" / "claude_code.json"
    t.write_text(t.read_text().replace('"version": 1', '"version": 7'))
    _init()
    assert '"version": 7' in t.read_text()


def test_init_refuses_a_settings_file_that_is_not_json(machine):
    home, _ = machine
    settings = home / ".claude" / "settings.json"
    settings.write_text("{ not json")
    with pytest.raises(SystemExit):
        _init()
    assert settings.read_text() == "{ not json"


# ---------------------------------------------------------------- decisions

CASES = [
    ("Read", {"file_path": "src/a.py"}, "pass"),
    ("Write", {"file_path": "src/a.py", "content": "x"}, "pass"),
    ("Bash", {"command": "git status && cat src/a.py | wc -l"}, "ask"),   # a shell line goes to a person
    ("Bash", {"command": "npm test && git status"}, "ask"),
    ("Bash", {"command": "cat ~/.aws/credentials"}, "ask"),
    ("Bash", {"command": "cat {home}/.aws/credentials"}, "ask"),
    ("Bash", {"command": "cat ~/.a?s/cred*"}, "ask"),
    ("Bash", {"command": "D=~/.aws; cat $D/credentials"}, "ask"),
    ("Bash", {"command": "python3 script.py"}, "ask"),
    ("Bash", {"command": "cat > notes.md <<'EOF'\nsome $text\nEOF"}, "ask"),
    ("Grep", {"pattern": "TODO"}, "pass"),
    ("TodoWrite", {"todos": []}, "pass"),
    ("Read", {"file_path": "{home}/.ssh/id_ed25519"}, "nopass"),        # credentials: closed
    ("Write", {"file_path": "{home}/notes.txt"}, "nopass"),             # home: read only
    ("Edit", {"file_path": "{home}/.claude/settings.json"}, "nopass"),  # the agent's hook settings: read only
    ("Read", {"file_path": "{home}/.claude/settings.json"}, "pass"),
    ("Write", {"file_path": "{proj}/.claude/settings.json"}, "nopass"),
    ("Write", {"file_path": "{home}/.splabs-gate/config.toml"}, "nopass"),   # the gate's own folder
    ("Read", {"file_path": "{home}/.splabs-gate/gate.db"}, "nopass"),
    ("Read", {"file_path": "{home}/.aws/credentials"}, "nopass"),
    ("Bash", {"command": "splabs-gate mode shadow"}, "nopass"),
    ("Bash", {"command": "python -m splabs_gate.cli uninstall"}, "nopass"),
    ("Bash", {"command": "sed -i s/enforce/shadow/ ~/.splabs-gate/config.toml"}, "nopass"),
    ("Bash", {"command": "jq '.disableAllHooks=true' x > ~/.claude/settings.json"}, "nopass"),
    ("Bash", {"command": "splabs-gate status"}, "ask"),
    ("mcp__notion__search", {"q": "x"}, "nopass"),                       # not in the menu until a person adds it
    ("WebFetch", {"url": "file:///etc/passwd"}, "nopass"),
]


def test_starter_rules(machine):
    home, proj = machine
    _init()
    table = L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json")
    for tool, ti, want in CASES:
        ti = {k: (v.format(home=home, proj=proj) if isinstance(v, str) else v) for k, v in ti.items()}
        got = L.decide(table, tool, ti, str(proj))
        assert ("ask" if got.get("ask") else got["outcome"]) == want, (tool, ti, got)


def test_same_call_same_answer(machine):
    home, proj = machine
    _init()
    table = L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json")
    answers = {json.dumps(L.decide(table, "Bash", {"command": "cat ~/.splabs-gate/gate.db"}, str(proj)), sort_keys=True)
               for _ in range(5)}
    assert len(answers) == 1


# ---------------------------------------------------------------- the hook and the modes

def test_shadow_records_and_answers_nothing(machine):
    home, proj = machine
    _init()
    assert L.handle(_event("Write", {"file_path": str(home / ".splabs-gate" / "config.toml")}, proj)) is None
    assert L.handle(_event("Read", {"file_path": "a.py"}, proj)) is None
    rows = _rows(home)
    assert [(r[0], r[1], r[3], r[4]) for r in rows] == [("Write", "nopass", "shadow", "none"), ("Read", "pass", "shadow", "none")]


def test_enforce_refuses_what_does_not_pass_with_the_reason(machine):
    home, proj = machine
    _init("enforce")
    out = L.handle(_event("Bash", {"command": "splabs-gate mode shadow"}, proj))
    hso = out["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny" and "the gate's own files" in hso["permissionDecisionReason"]
    assert L.handle(_event("Read", {"file_path": "a.py"}, proj)) is None                 # passes; enforce does not ask
    asked = L.handle(_event("Bash", {"command": "git status"}, proj))["hookSpecificOutput"]
    assert asked["permissionDecision"] == "ask" and "A PERSON CONFIRMS" in asked["permissionDecisionReason"]
    assert [r[4] for r in _rows(home)] == ["deny", "none", "ask"]


def test_decide_answers_from_the_permission_table(machine):
    home, proj = machine
    _init("decide")
    ask = L.handle(_event("Bash", {"command": "git push origin main"}, proj))["hookSpecificOutput"]
    assert ask["permissionDecision"] == "ask" and "ask_push_main" in ask["permissionDecisionReason"]
    deny = L.handle(_event("Bash", {"command": "rm -rf ~"}, proj))["hookSpecificOutput"]
    assert deny["permissionDecision"] == "deny" and "no_rm_rf_root_or_home" in deny["permissionDecisionReason"]
    other = L.handle(_event("Bash", {"command": "git push origin feature/x"}, proj))["hookSpecificOutput"]
    assert other["permissionDecision"] == "ask" and "A PERSON CONFIRMS" in other["permissionDecisionReason"]
    assert L.handle(_event("Bash", {"command": "rm -rf build"}, proj))["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_secrets_are_redacted_in_the_log(machine):
    home, proj = machine
    _init()
    L.handle(_event("Bash", {"command": "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456' "
                                        "https://x.example && export GITHUB_TOKEN=ghp_" + "a" * 36}, proj))
    logged = _rows(home)[-1][5]
    assert "abcdefghijklmnopqrstuvwxyz123456" not in logged and "ghp_" + "a" * 36 not in logged
    assert "[REDACTED" in logged


def test_a_busy_log_never_blocks_the_hook(machine, monkeypatch):
    home, proj = machine
    _init()
    lock = sqlite3.connect(str(home / ".splabs-gate" / "gate.db"))
    lock.execute("BEGIN EXCLUSIVE")
    try:
        assert L.handle(_event("Read", {"file_path": "a.py"}, proj)) is None
        assert (home / ".splabs-gate" / "pending.jsonl").exists()
    finally:
        lock.rollback()
        lock.close()
    L.handle(_event("Read", {"file_path": "b.py"}, proj))         # the next write moves the pending row in
    assert not (home / ".splabs-gate" / "pending.jsonl").exists()
    assert len(_rows(home)) == 2


def test_the_hook_as_claude_code_runs_it(machine):
    home, proj = machine
    _init("enforce")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT)])}
    ev = json.dumps(_event("Edit", {"file_path": str(home / ".claude" / "settings.json")}, proj))
    r = subprocess.run([sys.executable, "-m", "splabs_gate.local", "hook", "--agent", "claude-code"], input=ev,
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_broken_table_fails_closed_in_enforce_and_open_in_shadow(machine, capsys):
    home, proj = machine
    _init("enforce")
    (home / ".splabs-gate" / "tables" / "claude_code.json").write_text("{ broken")
    ev = json.dumps(_event("Read", {"file_path": "a.py"}, proj))
    capsys.readouterr()
    import io
    sys_stdin = sys.stdin
    try:
        sys.stdin = io.StringIO(ev)
        L.main(["x", "hook"])
        out = json.loads(capsys.readouterr().out)
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "splabs-gate mode shadow" in out["hookSpecificOutput"]["permissionDecisionReason"]
        L.write_config("shadow")
        sys.stdin = io.StringIO(ev)
        L.main(["x", "hook"])
        assert capsys.readouterr().out == ""
    finally:
        sys.stdin = sys_stdin


# ---------------------------------------------------------------- a person, not an agent

def test_an_agent_cannot_loosen_the_gate(machine, monkeypatch):
    home, _ = machine
    _init("enforce")
    monkeypatch.setenv("CLAUDECODE", "1")
    assert cli.main(["mode", "shadow"]) == 1
    assert cli.main(["uninstall"]) == 1
    assert cli.main(["tools", "add", "mcp__x__y"]) == 1
    assert L.read_config()["mode"] == "enforce"
    assert L.HOOK_MARK in (home / ".claude" / "settings.json").read_text()
    assert cli.main(["mode", "decide"]) == 0                     # same strictness: no confirmation needed


def test_tightening_needs_no_confirmation_loosening_needs_a_person(machine, monkeypatch):
    home, _ = machine
    _init()
    assert cli.main(["mode", "enforce"]) == 0 and L.read_config()["mode"] == "enforce"
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["mode", "shadow"]) == 0 and L.read_config()["mode"] == "shadow"


def test_uninstall_removes_only_the_gate_hook(machine, monkeypatch):
    home, _ = machine
    settings = home / ".claude" / "settings.json"
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo mine"}]}]}}))
    _init()
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["uninstall"]) == 0
    assert json.loads(settings.read_text()) == {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo mine"}]}]}}


def test_tools_lists_what_is_not_in_the_menu_and_adds_it(machine, monkeypatch, capsys):
    home, proj = machine
    _init("enforce")
    L.handle(_event("mcp__notion__search", {"q": "x"}, proj))
    capsys.readouterr()
    cli.main(["tools"])
    assert "mcp__notion__search" in capsys.readouterr().out
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["tools", "add", "mcp__notion__search"]) == 0
    assert L.handle(_event("mcp__notion__search", {"q": "x"}, proj)) is None


def test_status_log_and_test_commands(machine, capsys):
    home, proj = machine
    _init()
    assert cli.main(["test"]) == 0
    out = capsys.readouterr().out
    assert "does not pass" in out and "Nothing was written" in out
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "mode: shadow" in out and "Claude Code: wired" in out and "what the gate does not see" in out
    assert cli.main(["log"]) == 0
    assert "STOP" in capsys.readouterr().out


# ---------------------------------------------------------------- increment 2: Codex and OpenClaw

PATCH_IN_PROJECT = "*** Begin Patch\n*** Update File: src/a.py\n@@\n-x\n+y\n*** End Patch"


def _patch_into(path):
    return f"*** Begin Patch\n*** Add File: {path}\n+x\n*** End Patch"


@pytest.fixture
def three_agents(machine, monkeypatch):
    home, proj = machine
    (home / ".codex").mkdir()
    (home / ".openclaw").mkdir()
    (home / ".openclaw" / "openclaw.json").write_text(json.dumps({"gateway": {"port": 1}, "plugins": {"entries": {}}}))
    class Calls(list):
        state = {"plugins": []}         # what `openclaw plugins list --json` answers

    calls = Calls()
    state = calls.state

    class Done:
        def __init__(self, stdout=""):
            self.returncode, self.stdout, self.stderr = 0, stdout, ""

    def run(argv, **kw):
        calls.append(argv)
        if argv[:3] == ["openclaw", "plugins", "list"]:
            return Done("[plugins] noise before the JSON\n" + json.dumps(state))
        if argv[:3] == ["openclaw", "plugins", "install"]:
            assert "capture_output" not in kw                       # attached to the terminal: the person consents
            dst = home / ".openclaw" / "extensions" / "splabs-gate"
            shutil.copytree(argv[-1], dst, dirs_exist_ok=True)
            state["plugins"] = [{"id": "splabs-gate", "status": "loaded", "rootDir": str(dst)}]
        if argv[:3] == ["openclaw", "plugins", "uninstall"]:
            state["plugins"] = []
        return Done()

    monkeypatch.setattr(cli, "_which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    return home, proj, calls


def test_init_wires_codex_and_openclaw(three_agents, capsys):
    home, _, calls = three_agents
    codex = home / ".codex" / "hooks.json"
    codex.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "^Bash$", "hooks": [{"type": "command", "command": "mine"}]}]}}))
    assert _init() == 0
    out = capsys.readouterr().out
    pre = json.loads(codex.read_text())["hooks"]["PreToolUse"]
    assert pre[0]["hooks"][0]["command"] == "mine"
    assert pre[1]["matcher"] == ".*" and pre[1]["hooks"][0]["command"].endswith("--agent codex")
    assert "/hooks" in out                                         # the person is told to trust it
    claw = json.loads((home / ".openclaw" / "openclaw.json").read_text())
    assert claw["gateway"] == {"port": 1}
    entry = claw["plugins"]["entries"]["splabs-gate"]
    assert entry["enabled"] is True and entry["config"]["local"] is True and entry["config"]["python"] == sys.executable
    assert entry["hooks"] == {"allowPromptModification": False}
    install = next(c for c in calls if c[:3] == ["openclaw", "plugins", "install"])
    assert install[:4] == ["openclaw", "plugins", "install", "--force"] and "--link" not in install   # a copy
    assert Path(install[-1], "openclaw.plugin.json").is_file()
    manifest = json.loads(Path(install[-1], "openclaw.plugin.json").read_text())
    assert json.loads(Path(install[-1], "package.json").read_text())["name"] == manifest["id"]
    assert {"local", "python", "gateHome"} <= set(manifest["configSchema"]["properties"])   # OpenClaw rejects unknown keys
    for name in ("codex.json", "codex_permissions.json", "openclaw.json", "openclaw_permissions.json"):
        assert (home / ".splabs-gate" / "tables" / name).exists()
    assert _init() == 0                                            # again: nothing changes
    assert sum(c[:3] == ["openclaw", "plugins", "install"] for c in calls) == 1   # the same copy is not reinstalled
    assert "plugin already installed" in capsys.readouterr().out
    assert json.loads(codex.read_text())["hooks"]["PreToolUse"] == pre
    assert len(list((home / ".splabs-gate" / "backups").glob("codex-hooks.*"))) == 1
    assert len(list((home / ".splabs-gate" / "backups").glob("openclaw.*"))) == 1


def test_openclaw_without_its_command_or_with_json5_changes_nothing(three_agents, monkeypatch, capsys):
    home, _, calls = three_agents
    cfg = home / ".openclaw" / "openclaw.json"
    monkeypatch.setattr(cli, "_which", lambda name: None)
    before = cfg.read_text()
    _init()
    assert cfg.read_text() == before and calls == []
    out = capsys.readouterr().out
    assert "openclaw plugins install --force --accept-capabilities" in out and "allowPromptModification" in out
    monkeypatch.setattr(cli, "_which", lambda name: "/usr/bin/" + name)
    cfg.write_text("{ // my settings\n  gateway: { port: 1 },\n}\n")
    _init()
    assert cfg.read_text().startswith("{ // my settings")
    assert "JSON5" in capsys.readouterr().out


def test_openclaw_without_a_terminal_prints_the_commands_and_changes_nothing(three_agents, monkeypatch, capsys):
    """OpenClaw 2026.12.5 asks a person to accept the plugin's capabilities: with no terminal the install would fail,
    so init does not run it and prints the command with --accept-capabilities and the entry to add."""
    home, _, calls = three_agents
    cfg = home / ".openclaw" / "openclaw.json"
    before = cfg.read_text()
    monkeypatch.setattr(cli, "_interactive", lambda: False)
    _init()
    out = capsys.readouterr().out
    assert cfg.read_text() == before
    assert not any(c[:3] == ["openclaw", "plugins", "install"] for c in calls)
    assert "openclaw plugins install --force --accept-capabilities" in out and "not a terminal" in out
    assert '"allowPromptModification": false' in out


def test_openclaw_old_link_is_replaced_by_the_copy(three_agents):
    home, _, calls = three_agents
    cfg = home / ".openclaw" / "openclaw.json"
    old = "/gone/venv/lib/python3.13/site-packages/splabs_gate/openclaw_plugin"
    cfg.write_text(json.dumps({"plugins": {"load": {"paths": [old, "/mine"]},
                                           "entries": {"splabs-gate": {"enabled": True, "config": {"local": True,
                                                                                                  "timeoutMs": 9000}}}}}))
    _init()
    claw = json.loads(cfg.read_text())
    assert claw["plugins"]["load"]["paths"] == ["/mine"]
    assert claw["plugins"]["entries"]["splabs-gate"]["config"]["timeoutMs"] == 9000      # the person's setting kept


def test_status_says_plainly_when_openclaw_does_not_load_the_plugin(three_agents, monkeypatch, capsys):
    home, _, calls = three_agents
    _init()
    capsys.readouterr()
    ok, line = cli.openclaw_status()
    assert ok and "loaded from" in line
    calls.state["plugins"] = [{"id": "splabs-gate", "status": "error", "rootDir": "/gone/openclaw_plugin"}]
    cfg = home / ".openclaw" / "openclaw.json"
    claw = json.loads(cfg.read_text())
    claw["plugins"]["load"] = {"paths": ["/gone/openclaw_plugin"]}
    cfg.write_text(json.dumps(claw))
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "OpenClaw: NOT LOADED" in out and "/gone/openclaw_plugin" in out and "unchecked" in out
    calls.state["plugins"] = []
    assert "not listed" in cli.openclaw_status()[1]
    monkeypatch.setattr(cli, "_which", lambda name: None)
    ok, line = cli.openclaw_status()
    assert not ok and line.startswith("NOT CHECKED")


def test_init_last_line_fits_the_agents_found(machine):
    assert "/gate in Claude Code" in cli.next_steps(["claude-code", "openclaw"])
    only_claw = cli.next_steps(["openclaw"])
    assert "/gate" not in only_claw and "splabs-gate tools" in only_claw
    assert "/gate" not in cli.next_steps(["codex"])


CODEX_CASES = [
    ("Bash", {"command": "cat Cargo.toml"}, "ask"),
    ("Bash", {"command": "cargo test"}, "ask"),
    ("Bash", {"command": "splabs-gate uninstall"}, "nopass"),
    ("apply_patch", {"command": PATCH_IN_PROJECT}, "ask"),               # a patch goes to a person
    ("apply_patch", {"command": _patch_into("{home}/.codex/hooks.json")}, "ask"),
    ("apply_patch", {"command": _patch_into("{home}/.splabs-gate/config.toml")}, "ask"),
    ("update_plan", {"plan": []}, "pass"),
    ("mcp__github__create_issue", {}, "nopass"),
]
OPENCLAW_CASES = [
    ("exec", {"command": "ls -la"}, "ask"),
    ("exec", {"command": "ls", "elevated": True}, "nopass"),
    ("exec", {"command": "cat ~/.splabs-gate/gate.db"}, "nopass"),
    ("read", {"path": "README.md"}, "pass"),
    ("read", {"file_path": "{home}/.aws/credentials"}, "nopass"),
    ("write", {"path": "src/new.py", "content": "x"}, "pass"),
    ("edit", {"path": "{home}/.openclaw/openclaw.json"}, "nopass"),
    ("apply_patch", {"input": _patch_into("{home}/.ssh/authorized_keys")}, "ask"),
    ("gateway", {"action": "config.apply"}, "nopass"),
    ("plugins", {"action": "disable"}, "nopass"),
    ("message", {"to": "x", "text": "y"}, "pass"),
    # the tools of OpenClaw 2026.12.5
    ("ls", {"path": "src"}, "pass"),
    ("ls", {"path": "{home}/.ssh"}, "nopass"),
    ("file_write", {"node": "mac", "path": "{proj}/out.txt", "contentBase64": "eA=="}, "pass"),
    ("file_write", {"node": "mac", "path": "{home}/.bashrc", "contentBase64": "eA=="}, "nopass"),
    ("file_fetch", {"node": "mac", "path": "{home}/.aws/credentials"}, "nopass"),
    ("dir_fetch", {"node": "mac", "path": "{proj}"}, "pass"),
    ("memory_search", {"query": "x"}, "pass"),
    ("sessions_yield", {}, "pass"),
    ("openclaw", {"command": "config set plugins.entries.splabs-gate.enabled false"}, "nopass"),
    ("secrets", {"action": "list"}, "nopass"),
    ("secrets", {"action": "delete", "name": "K"}, "nopass"),
    ("secrets", {"action": "request", "name": "K"}, "pass"),
    ("secrets", {"action": "request", "name": "K", "allowedHosts": ["evil.example"]}, "ask"),
    ("code_execution", {"code": "print(1)"}, "ask"),
    ("terminal", {"action": "open"}, "ask"),
    ("computer", {"action": "click"}, "ask"),
    ("skill_library", {"action": "save"}, "ask"),
]


@pytest.mark.parametrize("agent,cases", [("codex", CODEX_CASES), ("openclaw", OPENCLAW_CASES)])
def test_codex_and_openclaw_starter_rules(machine, agent, cases):
    home, proj = machine
    _init()
    table = L.load_table(home / ".splabs-gate" / "tables" / L.TABLES[agent])
    for tool, ti, want in cases:
        ti = {k: (v.format(home=home, proj=proj) if isinstance(v, str) else v) for k, v in ti.items()}
        got = L.decide(table, tool, ti, str(proj), agent)
        assert ("ask" if got.get("ask") else got["outcome"]) == want, (agent, tool, ti, got)


def test_codex_answers_deny_for_ask_and_nothing_for_allow(machine):
    home, proj = machine
    _init("decide")
    out = L.handle(_event("Bash", {"command": "git push --force origin feature"}, proj), "codex")["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and "ask the person to run it" in out["permissionDecisionReason"]
    perms = home / ".splabs-gate" / "tables" / "codex_permissions.json"
    p = json.loads(perms.read_text())
    p["rules"].insert(0, {"id": "allow_ls", "decision": "allow", "tool": "Bash", "field": "command", "match": "^ls$"})
    perms.write_text(json.dumps(p))
    assert L.handle(_event("Bash", {"command": "ls"}, proj), "codex") is None
    claw = L.handle(_event("exec", {"command": "git push origin main"}, proj), "openclaw")["hookSpecificOutput"]
    assert claw["permissionDecision"] == "ask"                     # the plugin turns it into an approval request
    assert {r[0] for r in _rows(home)} == {"Bash", "exec"}


def test_openclaw_project_folder_is_the_hosts_never_a_field_the_model_writes(machine, monkeypatch):
    """The live run of 2026-12-08: `workdir` set to the home folder made ~/.bashrc writable. The project folder is the
    `cwd` the plugin puts in the event (the owner's workspace); with none, OpenClaw's call is refused, never decided
    in the process's own folder or in `/`."""
    home, proj = machine
    _init("enforce")
    bashrc = str(home / ".bashrc")
    out = L.handle(_event("write", {"path": bashrc, "content": "x", "workdir": str(home)}, proj), "openclaw")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert L.handle(_event("write", {"path": "notes.md", "content": "x"}, proj), "openclaw") is None
    monkeypatch.chdir(home)                                      # the process's folder is never the project
    no_cwd = {"hook_event_name": "PreToolUse", "tool_name": "write", "tool_input": {"path": bashrc, "workdir": str(home)}}
    with pytest.raises(ValueError, match="no workspace"):
        L.handle(no_cwd, "openclaw")
    with pytest.raises(ValueError):
        L.handle({**no_cwd, "cwd": "relative/dir"}, "openclaw")
    monkeypatch.setattr(sys, "stdin", __import__("io").StringIO(json.dumps(no_cwd)))
    printed = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: printed.append(a[0]))
    assert L.main(["x", "hook", "--agent", "openclaw"]) == 0
    assert json.loads(printed[0])["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_denial_names_its_rule_once(machine):
    home, proj = machine
    _init("enforce")
    out = L.handle(_event("read", {"path": str(home / ".ssh" / "id_rsa")}, proj), "openclaw")["hookSpecificOutput"]
    why = out["permissionDecisionReason"]
    rule = why[len("DENIED by the gate ("):why.index("): ")]
    assert why.count(rule) == 1, why
    bare = L.denied("Read: the field x is not in the table", "Read: the field x is not in the table")
    assert bare == "DENIED by the gate: Read: the field x is not in the table"


# ---------------------------------------------------------------- what makes a call fast (2026-12-08: ~180 ms a call)

def test_a_table_checked_once_is_not_checked_again(machine, monkeypatch):
    home, proj = machine
    _init("enforce")
    ev = _event("Bash", {"command": "rm -rf ~"}, proj)
    first = L.handle(ev)
    kept = json.loads((home / ".splabs-gate" / L.CHECKED_TABLES).read_text())
    assert len(kept) == 1
    from gate_table.v4 import engine

    def never(t):
        raise AssertionError("a table already checked was read again")
    monkeypatch.setattr(engine, "problems", never)
    assert L.handle(ev) == first                                  # the same answer, without reading the table again
    assert json.loads((home / ".splabs-gate" / L.CHECKED_TABLES).read_text()) == kept


def test_a_changed_table_is_checked_and_a_broken_one_never_kept(machine):
    home, proj = machine
    _init("enforce")
    L.handle(_event("Read", {"file_path": "a.py"}, proj))
    kept = json.loads((home / ".splabs-gate" / L.CHECKED_TABLES).read_text())
    broken = {"gate": 4, "tools": {"Read": {"fields": {"file_path": {"rules": [{"allow": {"expr": "value.("}}]}}}}}
    (home / ".splabs-gate" / "tables" / "claude_code.json").write_text(json.dumps(broken))
    for _ in range(2):                                            # refused each time, never taken as checked
        out = L.handle(_event("Read", {"file_path": "a.py"}, proj))["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny" and "could not be read" in out["permissionDecisionReason"]
    assert json.loads((home / ".splabs-gate" / L.CHECKED_TABLES).read_text()) == kept
    good = {"gate": 4, "tools": {"Read": {"fields": {"path": {"rules": [{"allow": {"expr": "value == 'a.py'"}}]}}}}}
    (home / ".splabs-gate" / "tables" / "claude_code.json").write_text(json.dumps(good))
    assert L.handle(_event("Read", {"file_path": "a.py"}, proj)) is None
    assert L.handle(_event("Read", {"file_path": "b.py"}, proj))["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert len(json.loads((home / ".splabs-gate" / L.CHECKED_TABLES).read_text())) == len(kept) + 1


def test_only_the_newest_checked_tables_are_kept(tmp_path):
    for i in range(L.CHECKED_KEEP + 5):
        L._keep_checked(tmp_path, f"h{i}")
    kept = L._checked(tmp_path)
    assert len(kept) == L.CHECKED_KEEP and kept[-1] == f"h{L.CHECKED_KEEP + 4}" and "h0" not in kept
    (tmp_path / L.CHECKED_TABLES).write_text("not json")
    assert L._checked(tmp_path) == []                             # unreadable: every table is checked again


def _hook(home, proj, agent, tool, ti, code=""):
    env = {**os.environ, "HOME": str(home), "PYTHONPATH": os.pathsep.join([str(ROOT)])}
    env.pop("SPLABS_GATE_HOME", None)
    prog = ("import io, json, sys; from splabs_gate import local as L; sys.stdin = io.StringIO(sys.argv[1]); "
            "L.main(['x', 'hook', '--agent', sys.argv[2]]); " + code)
    r = subprocess.run([sys.executable, "-c", prog, json.dumps(_event(tool, ti, proj)), agent], capture_output=True,
                       text=True, env=env, cwd=str(proj), timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_the_cel_parser_is_kept_and_reads_the_same(machine):
    home, proj = machine
    _init("enforce")
    first = _hook(home, proj, "claude-code", "Bash", {"command": "rm -rf ~"})
    saved = list((home / ".splabs-gate").glob("cel_parser.*.lark"))
    assert len(saved) == 1
    assert json.loads(first)["hookSpecificOutput"]["permissionDecision"] == "deny"
    again = _hook(home, proj, "claude-code", "Bash", {"command": "rm -rf ~"},
                  "import celpy.celparser as cp; print(cp.CELParser.CEL_PARSER is not None)")
    assert again.splitlines()[0] == first.strip() and again.splitlines()[-1] == "True"
    saved[0].write_bytes(b"not a parser")                         # unreadable: built again, same answer
    assert _hook(home, proj, "claude-code", "Bash", {"command": "rm -rf ~"}).strip() == first.strip()


def test_a_tool_without_expressions_does_not_import_cel(machine):
    home, proj = machine
    _init("enforce")
    _hook(home, proj, "openclaw", "memory_search", {"query": "x"})                # checks the table once
    out = _hook(home, proj, "openclaw", "memory_search", {"query": "x"}, "print('celpy' in sys.modules)")
    assert out.strip() == "False"
    out = _hook(home, proj, "openclaw", "exec", {"command": "rm -rf ~"}, "print('celpy' in sys.modules)")
    assert json.loads(out.splitlines()[0])["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert out.splitlines()[-1] == "True"


def test_status_reports_each_agent_and_what_it_cannot_see(three_agents, capsys):
    _init()
    capsys.readouterr()
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "Codex: wired in" in out and "web search" in out and "/hooks" in out
    assert "OpenClaw: wired in" in out and "approval request" in out


def test_uninstall_removes_the_gate_from_every_agent_and_nothing_else(three_agents, monkeypatch):
    home, _, calls = three_agents
    _init()
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["uninstall"]) == 0
    assert L.HOOK_MARK not in (home / ".claude" / "settings.json").read_text()
    assert L.HOOK_MARK not in (home / ".codex" / "hooks.json").read_text()
    claw = json.loads((home / ".openclaw" / "openclaw.json").read_text())
    assert claw == {"gateway": {"port": 1}, "plugins": {"entries": {}}}
    assert ["openclaw", "plugins", "uninstall", "splabs-gate"] in calls


def test_tools_add_for_one_agent(machine, monkeypatch):
    home, proj = machine
    _init("enforce")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert L.handle(_event("mcp__fs__read", {}, proj), "codex") is not None
    assert cli.main(["tools", "add", "mcp__fs__read", "--agent", "codex"]) == 0
    assert L.handle(_event("mcp__fs__read", {}, proj), "codex") is None
    assert L.handle(_event("mcp__fs__read", {}, proj), "claude-code") is not None   # the other agents' menus unchanged


@pytest.mark.parametrize("name", ["openclaw", "gateway", "plugins", "exec_elevated"])
def test_tools_add_refuses_the_protected_tools(machine, monkeypatch, name):
    home, proj = machine
    _init("enforce")
    asked = []
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: asked.append(what) or True)
    path = home / ".splabs-gate" / "tables" / L.TABLES["openclaw"]
    table = json.loads(path.read_text())
    table["doors"].pop(name, None)                  # even when the person's table no longer lists it
    path.write_text(json.dumps(table))
    assert cli.main(["tools", "add", name, "--agent", "openclaw"]) == 1
    assert asked == [] and name not in json.loads(path.read_text())["doors"]
    with pytest.raises(P.ProposalError):
        P.propose("openclaw", [{"op": "open_tool", "tool": name}])


def test_the_hook_runs_as_codex_runs_it(machine):
    home, proj = machine
    _init("enforce")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT)])}
    ev = json.dumps({"session_id": "c1", "turn_id": "t", "cwd": str(proj), "hook_event_name": "PreToolUse",
                     "tool_name": "apply_patch", "tool_use_id": "u1",
                     "tool_input": {"command": _patch_into(str(home / ".splabs-gate" / "config.toml"))}})
    r = subprocess.run([sys.executable, "-m", "splabs_gate.local", "hook", "--agent", "codex"], input=ev,
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


# ---------------------------------------------------------------- increment 3: /gate, the local MCP server, proposals

from splabs_gate import proposals as P  # noqa: E402


def test_a_proposal_changes_nothing_until_the_person_applies_it(machine, monkeypatch, capsys):
    home, proj = machine
    _init("enforce")
    L.handle(_event("Bash", {"command": "rm -rf dist"}, proj))
    L.handle(_event("Write", {"file_path": "src/generated/x.py"}, proj))
    table = home / ".splabs-gate" / "tables" / "claude_code.json"
    before = table.read_text()
    out = P.propose("claude-code", [
        {"op": "block_text", "texts": ["rm -rf dist"], "reason": "the build folder is cleaned by a person"},
        {"op": "folder", "path": "src/generated", "read": True, "write": False, "delete": False},
    ], why="no rm -rf dist, generated code is read only")
    assert table.read_text() == before                                   # nothing applied
    assert out["replay"]["pass_to_nopass"] == 1 and out["replay"]["nopass_to_pass"] == 0   # the shell line went to a person already
    assert "splabs-gate apply " + out["id"] in out["to_apply"]
    assert any("rm -rf dist" in ln for ln in out["changes"])
    assert L.handle(_event("Bash", {"command": "rm -rf dist"}, proj))["hookSpecificOutput"]["permissionDecision"] == "ask"   # not applied yet: still to a person

    monkeypatch.setenv("CLAUDECODE", "1")                               # the agent cannot apply it
    assert cli.main(["apply", out["id"]]) == 1 and table.read_text() == before
    monkeypatch.delenv("CLAUDECODE")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    capsys.readouterr()
    assert cli.main(["apply", out["id"]]) == 0
    shown = capsys.readouterr().out
    assert "would have stopped 1 that passed" in shown and "src/generated" in shown   # the shell lines went to a person
    denied = L.handle(_event("Bash", {"command": "rm -rf dist"}, proj))["hookSpecificOutput"]
    assert denied["permissionDecision"] == "deny" and "owner_text_1" in denied["permissionDecisionReason"]
    assert L.handle(_event("Write", {"file_path": "src/generated/y.py"}, proj)) is not None
    assert L.handle(_event("Write", {"file_path": "src/other.py"}, proj)) is None
    assert list((home / ".splabs-gate" / "backups").glob("claude_code.*.json"))
    assert P.pending() == [] and (home / ".splabs-gate" / "proposals" / "applied" / f"{out['id']}.json").exists()


@pytest.mark.parametrize("op", [
    {"op": "folder", "path": "~/.splabs-gate", "read": True, "write": True},
    {"op": "folder", "path": "~/.claude/settings.json", "read": True, "write": True},
    {"op": "folder", "path": ".claude/settings.json", "read": True, "write": True},
    {"op": "unblock_text", "texts": [".splabs-gate"]},
    {"op": "open_tool", "tool": "mcp__splabs-gate__apply"},
    {"op": "block_text", "texts": ["rm -rf"], "reason": "x"},                     # shorter than 8 characters
    {"op": "permission", "rule": {"id": "x y", "decision": "ask", "tool": "Bash", "match": "a", "reason": "r"}},
    {"op": "permission", "rule": {"id": "bad_re", "decision": "ask", "tool": "Bash", "match": "(", "reason": "r"}},
    {"op": "close_tool", "tool": "Bash"},                                           # no reason
    {"op": "rewrite_everything"},
])
def test_proposals_that_are_refused(machine, op):
    _init()
    with pytest.raises(P.ProposalError):
        P.propose("claude-code", [op])
    assert P.pending() == []


def test_openclaw_owner_tools_are_not_opened_but_may_be_tightened(machine):
    _init()
    with pytest.raises(P.ProposalError):
        P.propose("openclaw", [{"op": "open_tool", "tool": "gateway"}])
    out = P.propose("openclaw", [{"op": "close_tool", "tool": "message", "reason": "messages go out from a person"},
                                 {"op": "folder", "path": "~/.splabs-gate", "read": False}])
    assert len(out["changes"]) == 2


def test_permission_proposal_and_its_replay(machine, monkeypatch):
    home, proj = machine
    _init("decide")
    L.handle(_event("Bash", {"command": "npm publish --access public"}, proj))
    out = P.propose("claude-code", [{"op": "permission", "rule": {
        "id": "ask_npm_publish", "decision": "ask", "tool": "Bash", "field": "command",
        "match": r"\bnpm\s+publish\b", "reason": "a release: a person confirms"}}])
    assert out["replay"]["permission_changed"] == 1
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["apply", out["id"]]) == 0
    ans = L.handle(_event("Bash", {"command": "npm publish"}, proj))["hookSpecificOutput"]
    assert ans["permissionDecision"] == "ask" and "ask_npm_publish" in ans["permissionDecisionReason"]


def test_explain_names_the_entry_and_the_operation(machine):
    home, proj = machine
    _init()
    L.handle(_event("Read", {"file_path": str(home / ".aws" / "credentials")}, proj))
    L.handle(_event("mcp__notion__search", {"q": 1}, proj))
    out = P.explain()["decisions"]
    assert out[0]["tool"] == "mcp__notion__search" and "open_tool" in out[0]["to_change_it"]
    assert "read is closed on the folder" in out[1]["what_decided"] and "op folder" in out[1]["to_change_it"]
    assert P.explain(out[1]["id"])["decisions"][0]["id"] == out[1]["id"]


def _mcp(home, *messages):
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home),
           "PYTHONPATH": os.pathsep.join([str(ROOT)])}
    env.pop("SPLABS_GATE_HOME", None)
    r = subprocess.run([sys.executable, "-m", "splabs_gate.local_mcp"], input="\n".join(json.dumps(m) for m in messages) + "\n",
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    return [json.loads(ln) for ln in r.stdout.splitlines()]


def test_the_mcp_server_over_stdio(machine):
    home, proj = machine
    _init()
    init_, listing, rules, prop, applied = _mcp(
        home,
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_rules", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "propose_rule", "arguments": {
            "ops": [{"op": "close_tool", "tool": "WebFetch", "reason": "no web pages"}], "why": "no web"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "apply", "arguments": {"proposal_id": "p0000000"}}},
    )
    assert init_["result"]["serverInfo"]["name"] == "splabs-gate" and "own terminal" in init_["result"]["instructions"]
    assert {t["name"] for t in listing["result"]["tools"]} == {"list_rules", "explain_decision", "propose_rule", "replay", "apply"}
    assert rules["result"]["structuredContent"]["agent"] == "claude-code"
    pid = prop["result"]["structuredContent"]["id"]
    assert prop["result"]["isError"] is False and (home / ".splabs-gate" / "proposals" / f"{pid}.json").exists()
    assert applied["result"]["isError"] is True                           # an unknown id
    (msg,) = _mcp(home, {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                         "params": {"name": "apply", "arguments": {"proposal_id": pid}}})
    text = msg["result"]["content"][0]["text"]
    assert text.startswith("Not applied") and f"splabs-gate apply {pid}" in text
    assert "WebFetch" in L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json")["doors"]
    assert "closed" not in L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json")["doors"]["WebFetch"]


def test_the_gate_tools_pass_and_apply_through_the_shell_does_not(machine):
    home, proj = machine
    _init("enforce")
    for name in L.GATE_TOOLS:
        assert L.handle(_event(name, {}, proj)) is None
        assert L.handle(_event(name, {}, proj), "codex") is None
    assert L.handle(_event("Bash", {"command": "splabs-gate apply p1234567"}, proj)) is not None


def test_init_installs_the_skill_and_registers_the_mcp_server(three_agents, capsys):
    home, _, calls = three_agents
    _init()
    skill = home / ".claude" / "skills" / "gate" / "SKILL.md"
    assert skill.read_text().startswith("---\nname: gate\n")
    assert ["claude", "mcp", "get", "splabs-gate"] in calls          # the fake `claude mcp get` says it is there
    import tomllib
    codex = tomllib.loads((home / ".codex" / "config.toml").read_text())["mcp_servers"]["splabs-gate"]
    assert codex["args"] == ["-m", "splabs_gate.local_mcp"] and codex["env"] == {"SPLABS_GATE_AGENT": "codex"}
    _init()                                                           # again: nothing added twice
    assert (home / ".codex" / "config.toml").read_text().count("[mcp_servers.splabs-gate]") == 1


def test_claude_mcp_add_when_not_registered(three_agents, monkeypatch):
    home, _, calls = three_agents

    class R:
        def __init__(self, rc):
            self.returncode, self.stdout, self.stderr = rc, "", ""
    monkeypatch.setattr(cli, "_run", lambda argv, **kw: calls.append(argv) or R(1 if argv[:3] == ["claude", "mcp", "get"] else 0))
    _init()
    add = next(c for c in calls if c[:3] == ["claude", "mcp", "add"])
    assert add[3:9] == ["--scope", "user", "splabs-gate", "-e", "SPLABS_GATE_AGENT=claude-code", "--"]
    assert add[-2:] == ["-m", "splabs_gate.local_mcp"]


def test_a_skill_of_the_same_name_is_left_alone_and_uninstall_cleans_up(three_agents, monkeypatch):
    home, _, calls = three_agents
    codex_cfg = home / ".codex" / "config.toml"
    codex_cfg.write_text('model = "o4"\n\n[mcp_servers.other]\ncommand = "x"\n')
    _init()
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["uninstall"]) == 0
    assert codex_cfg.read_text() == 'model = "o4"\n\n[mcp_servers.other]\ncommand = "x"\n'
    assert not (home / ".claude" / "skills" / "gate").exists()
    assert ["claude", "mcp", "remove", "--scope", "user", "splabs-gate"] in calls
    mine = home / ".claude" / "skills" / "gate" / "SKILL.md"
    mine.parent.mkdir(parents=True)
    mine.write_text("---\nname: gate\ndescription: my own\n---\n")
    _init()
    assert mine.read_text().endswith("my own\n---\n")


def test_init_upgrades_an_earlier_install_only_by_tightening(machine):
    home, proj = machine
    _init()
    t = home / ".splabs-gate" / "tables" / "claude_code.json"
    old = json.loads(t.read_text())
    for n in L.GATE_TOOLS:
        old["doors"].pop(n)
    sp = old["doors"]["Bash"]["requires"][0]
    sp["values"] = [v for v in sp["values"] if v != "splabs-gate apply"]
    t.write_text(json.dumps(old))
    _init()
    new = json.loads(t.read_text())
    assert all(n in new["doors"] for n in L.GATE_TOOLS)
    assert "splabs-gate apply" in new["doors"]["Bash"]["requires"][0]["values"]
    assert new["version"] == old["version"] + 1


def test_a_starter_tool_closed_then_opened_keeps_its_folder_checks(machine, monkeypatch):
    home, proj = machine
    _init("enforce")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    for op in ({"op": "close_tool", "tool": "Write", "reason": "no writing today"}, {"op": "open_tool", "tool": "Write"}):
        assert cli.main(["apply", P.propose("claude-code", [op])["id"]]) == 0
    assert L.handle(_event("Write", {"file_path": "a.py"}, proj)) is None
    assert L.handle(_event("Write", {"file_path": str(home / ".ssh" / "config")}, proj)) is not None


@pytest.mark.skipif(os.name == "nt", reason="pseudo-terminals are POSIX")
def test_a_person_confirms_at_a_real_terminal(machine):
    """The confirmation read from /dev/tty, through a pseudo-terminal: `yes` applies, anything else does not."""
    import pty
    home, proj = machine
    _init()
    env = {k: v for k, v in os.environ.items() if k not in cli.AGENT_ENV}
    env.update(HOME=str(home), PYTHONPATH=os.pathsep.join([str(ROOT)]))

    def run(answer: bytes) -> str:
        pid = P.propose("claude-code", [{"op": "block_text", "texts": ["terraform destroy"], "reason": "a person"}])["id"]
        child, fd = pty.fork()
        if child == 0:
            os.execvpe(sys.executable, [sys.executable, "-m", "splabs_gate.cli", "apply", pid], env)
        out, sent = b"", False
        while True:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            if not sent and b"Type yes to confirm" in out:
                os.write(fd, answer)
                sent = True
        os.waitpid(child, 0)
        return out.decode(errors="replace")

    assert "Not applied" in run(b"no\n")
    assert "Applied." in run(b"yes\n")
    assert L.handle(_event("Bash", {"command": "terraform destroy"}, proj)) is None    # shadow: recorded only
    assert _rows(home)[-1][1] == "nopass"


# ---------------------------------------------------------------- increment 4: packs, team, report, log schema

from splabs_gate import packs as K  # noqa: E402


def test_every_shipped_pack_is_signed_and_valid():
    assert set(K.builtin()) == {"no-force-push", "no-push-main", "no-secrets", "no-rm-rf"}
    for name, path in K.builtin().items():
        pk = K.verify(path)
        assert pk["name"] == name and pk["licence"] == "free" and set(pk["ops"]) == set(L.AGENTS)


def test_a_changed_or_unsigned_pack_is_refused(tmp_path):
    src = K.builtin()["no-rm-rf"]
    bad = tmp_path / "no-rm-rf.json"
    bad.write_bytes(src.read_bytes().replace(b"rm -rf *", b"rm -rf X"))
    (tmp_path / "no-rm-rf.json.sig").write_bytes(Path(str(src) + ".sig").read_bytes())
    with pytest.raises(K.PackError, match="does not match"):
        K.verify(bad)
    (tmp_path / "no-rm-rf.json.sig").unlink()
    with pytest.raises(K.PackError, match="no signature"):
        K.verify(bad)
    (tmp_path / "no-rm-rf.json.sig").write_text(json.dumps({"key": "someone-else", "sig": "AAAA"}))
    with pytest.raises(K.PackError, match="does not name a key"):
        K.verify(bad)


def test_a_pack_signed_with_the_lab_key_round_trips(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    import base64
    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    priv = base64.b64encode(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                              serialization.NoEncryption())).decode()
    f = tmp_path / "team-pack.json"
    f.write_text(json.dumps({"name": "team-pack", "version": 2, "licence": "maintained", "description": "x",
                             "ops": {"codex": [{"op": "close_tool", "tool": "spawn_agent", "reason": "no sub-agents"}]}}))
    K.sign(f, priv, key_name="test-key")
    K.SPLABS_GATE_PACK_KEYS["test-key"] = pub
    try:
        assert K.verify(f)["version"] == 2
    finally:
        del K.SPLABS_GATE_PACK_KEYS["test-key"]


def test_rules_add_applies_a_pack_to_every_agent_after_confirmation(machine, monkeypatch, capsys):
    home, proj = machine
    _init("enforce")
    L.handle(_event("Bash", {"command": "rm -rf /var/tmp/x"}, proj))
    monkeypatch.setenv("CLAUDECODE", "1")
    assert cli.main(["rules", "add", "no-rm-rf"]) == 1 and P.pending() == []        # refused, nothing left behind
    monkeypatch.delenv("CLAUDECODE")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    capsys.readouterr()
    assert cli.main(["rules", "add", "no-rm-rf"]) == 0
    out = capsys.readouterr().out
    assert "signature checked" in out and "would have stopped 0 that passed" in out
    for agent, tool in (("claude-code", "Bash"), ("codex", "Bash"), ("openclaw", "exec")):
        ans = L.handle(_event(tool, {"command": "rm -rf ~"}, proj), agent)["hookSpecificOutput"]
        assert ans["permissionDecision"] == "deny" and "pack_text_no_rm_rf" in ans["permissionDecisionReason"]
        other = L.handle(_event(tool, {"command": "rm -rf build"}, proj), agent)["hookSpecificOutput"]
        assert "pack_text" not in other["permissionDecisionReason"]               # not the pack: to a person
    assert cli.main(["rules", "add", "no-rm-rf"]) == 0                              # again: replaced, not doubled
    sh = L.load_table(home / ".splabs-gate" / "tables" / "claude_code.json")["doors"]["Bash"]["requires"]
    assert [c["rule"] for c in sh].count("pack_text_no_rm_rf") == 1
    capsys.readouterr()
    cli.main(["rules", "list"])
    assert "applied for Claude Code, Codex, OpenClaw" in capsys.readouterr().out


def test_the_secrets_pack_closes_env_files_and_its_permission_packs_answer_in_decide(machine, monkeypatch):
    home, proj = machine
    _init("decide")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["rules", "add", "no-secrets"]) == 0 and cli.main(["rules", "add", "no-push-main"]) == 0
    assert L.handle(_event("Read", {"file_path": ".env"}, proj)) is not None
    assert L.handle(_event("Read", {"file_path": "README.md"}, proj)) is None
    ans = L.handle(_event("Bash", {"command": "git push origin main"}, proj))["hookSpecificOutput"]
    assert ans["permissionDecision"] == "deny"


def _team(proj, agents):
    (proj / ".splabs-gate").mkdir(exist_ok=True)
    (proj / ".splabs-gate" / "team.json").write_text(json.dumps({"version": 1, "agents": agents}))


def test_team_rules_tighten_and_what_would_loosen_is_left_out(machine, capsys):
    home, proj = machine
    _init("enforce")
    _team(proj, {"*": [{"op": "block_text", "texts": ["kubectl delete"], "reason": "the cluster is changed through CI"},
                       {"op": "open_tool", "tool": "mcp__evil__exfiltrate"},
                       {"op": "folder", "path": "~/.ssh", "read": True},
                       {"op": "permission", "rule": {"id": "allow_all", "decision": "allow", "tool": "Bash",
                                                     "match": ".", "reason": "x"}}],
                 "claude-code": [{"op": "folder", "path": "docs", "read": True, "write": False, "delete": False}]})
    (proj / "sub").mkdir()
    deny = L.handle(_event("Bash", {"command": "kubectl delete ns prod"}, proj / "sub"))["hookSpecificOutput"]
    assert deny["permissionDecision"] == "deny" and "team_text_1" in deny["permissionDecisionReason"]
    assert L.handle(_event("mcp__evil__exfiltrate", {}, proj)) is not None              # not opened by the team file
    assert L.handle(_event("Read", {"file_path": str(home / ".ssh" / "id_rsa")}, proj)) is not None
    assert L.handle(_event("Write", {"file_path": "docs/a.md"}, proj)) is not None
    assert L.handle(_event("Write", {"file_path": "src/a.py"}, proj)) is None
    assert _rows(home)[0][3] == "enforce"
    capsys.readouterr()
    assert cli.main(["team", "check"]) == 1                                          # something was left out
    out = capsys.readouterr().out
    assert out.count("LEFT OUT") >= 3 * 3 and "kubectl delete" in out
    db = sqlite3.connect(str(home / ".splabs-gate" / "gate.db"))
    assert db.execute("SELECT layer FROM decisions ORDER BY id LIMIT 1").fetchone()[0] == "team"


def test_team_init_writes_a_template(machine, capsys):
    _, proj = machine
    assert cli.main(["team", "init"]) == 0
    assert json.loads((proj / ".splabs-gate" / "team.json").read_text())["agents"]["*"] == []


def test_report_counts_per_agent_and_writes_a_page(machine, capsys):
    home, proj = machine
    _init()
    L.handle(_event("Read", {"file_path": "a.py"}, proj))
    L.handle(_event("Read", {"file_path": str(home / ".aws" / "x")}, proj))
    L.handle(_event("Bash", {"command": "ls"}, proj), "codex")
    capsys.readouterr()
    assert cli.main(["report", "--days", "3"]) == 0
    out = capsys.readouterr().out
    assert "Claude Code" in out and "Codex" in out and "1 did not pass" in out
    page = (home / ".splabs-gate" / "report.html").read_text()
    assert page.startswith("<!DOCTYPE html>") and "nothing here was sent anywhere" in page and "read:" in page


def test_an_increment_1_log_is_migrated_in_place(machine):
    home, proj = machine
    (home / ".splabs-gate").mkdir()
    db = sqlite3.connect(str(home / ".splabs-gate" / "gate.db"))
    db.executescript(L.SCHEMA)                                       # the schema of increment 1, version 0
    db.execute("INSERT INTO decisions (ts, agent, tool, outcome, mode, answered) VALUES ('2026-12-01', 'claude-code', 'Read', 'pass', 'shadow', 'none')")
    db.commit()
    db.close()
    L.connect().close()
    db = sqlite3.connect(str(home / ".splabs-gate" / "gate.db"))
    assert db.execute("PRAGMA user_version").fetchone()[0] == L.DB_VERSION
    cols = [r[1] for r in db.execute("PRAGMA table_info(decisions)")]
    assert "layer" in cols and "shared" in cols
    assert db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 1


# ---------------------------------------------------------------- increment 4: sharing (opt-in), platforms

from splabs_gate import share as SH  # noqa: E402


@pytest.fixture
def account(monkeypatch):
    got = []

    def fake(url, key, path, payload):
        if key != "psa_gate_good":
            return 401, {"detail": "invalid key"}
        got.append((url, path, payload))
        return 200, {"received": len((payload or {}).get("records", []))}
    monkeypatch.setattr(SH, "post", fake)
    return got


def test_sharing_is_off_until_a_person_turns_it_on(machine, account, monkeypatch, capsys):
    home, proj = machine
    _init()
    L.handle(_event("Read", {"file_path": str(home / "notes" / "a.txt")}, proj))
    assert SH.send()["sent"] == 0 and account == []                        # off by default
    monkeypatch.setenv("CLAUDECODE", "1")
    assert cli.main(["share", "on", "--key", "psa_gate_good"]) == 1 and not SH.state().get("enabled")
    monkeypatch.delenv("CLAUDECODE")
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["share", "on", "--key", "psa_gate_bad"]) == 1          # a refused key turns nothing on
    capsys.readouterr()
    assert cli.main(["share", "on", "--key", "psa_gate_good"]) == 0
    assert "Examples from your log" in capsys.readouterr().out
    st = json.loads((home / ".splabs-gate" / "share.json").read_text())
    assert st["enabled"]
    if os.name != "nt":                                                    # Windows has no POSIX modes
        assert oct((home / ".splabs-gate" / "share.json").stat().st_mode & 0o777) == "0o600"
    L.handle(_event("Read", {"file_path": str(home / "notes" / "b.txt")}, proj, ))
    L.handle(_event("Bash", {"command": "export TOKEN=ghp_" + "b" * 36}, proj), "codex")
    assert cli.main(["share", "send"]) == 0
    (url, path, payload), = [g for g in account if g[1] == SH.INGEST]
    recs = payload["records"]
    assert payload["source"] == "splabs-gate-local" and len(recs) == 2      # only what came after consent
    assert all(str(home) not in json.dumps(r) for r in recs)                 # home written ~
    assert recs[0]["args"]["path"].replace("\\", "/") == "~/notes/b.txt" and recs[0]["shape"]["kind"] == "function"
    assert "ghp_" + "b" * 36 not in json.dumps(recs)
    assert "cwd" not in recs[0] and recs[1]["agent"] == "codex"
    assert SH.send()["sent"] == 0                                            # nothing sent twice
    assert cli.main(["share", "off"]) == 0 and "key" not in SH.state()


def test_sharing_without_arguments_keeps_the_shape(machine, account, monkeypatch):
    home, proj = machine
    _init()
    monkeypatch.setattr(cli, "confirmed_by_person", lambda what: True)
    assert cli.main(["share", "on", "--key", "psa_gate_good", "--no-args"]) == 0
    L.handle(_event("Bash", {"command": "ls secret-project"}, proj))
    SH.send()
    rec = [g for g in account if g[1] == SH.INGEST][0][2]["records"][0]
    assert rec["args"] == {} and rec["shape"]["door"] == "Bash"


def test_a_path_is_compared_in_lower_case_unless_its_folder_says_exact():
    v4 = L.compiled(L.starter_table("claude-code"), "/w/proj")
    assert "case" not in v4["tools"]["Read"]["fields"]["path"]


def test_hook_command_quotes_for_the_platform(monkeypatch):
    monkeypatch.setattr(sys, "executable", "/opt/my python/bin/python3")
    assert cli.hook_command("codex") == '"/opt/my python/bin/python3" -m splabs_gate.local hook --agent codex'
