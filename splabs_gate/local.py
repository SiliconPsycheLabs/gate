"""The gate on the developer's own machine, in front of Claude Code. No server, no key, offline.

`splabs-gate init` (`splabs_gate.cli`) writes `~/.splabs-gate/` and wires Claude Code's PreToolUse hook to

    <python> -m splabs_gate.local hook --agent claude-code

which reads the tool call on stdin, decides it on this machine with the table engine (`gate_table`) and the tables in
`~/.splabs-gate/tables/`, writes the decision to `~/.splabs-gate/gate.db` (SQLite, WAL) and, by the mode in
`config.toml`, answers Claude Code:

  shadow (the default)  answers nothing: the decision is recorded, the call runs as Claude Code's own rules say.
  enforce               a call that does not pass is refused, and the model reads the rule's fixed reason. A hook that
                        fails refuses the call too, and the reason tells the person how to switch back to shadow from
                        their own terminal.
  decide                as enforce, and a call that passes gets the permission table's answer (allow, deny, ask);
                        a call no permission rule matches gets no answer.

The starter tables are written for this machine: the folder Claude Code works in (`$PROJECT`, the call's cwd) can be
read, written and cleaned; the home folder can be read except the places that hold credentials; the temporary
folders can be written; the gate's own folder (`$GATE`) cannot be touched; the agents' hook settings can only be
read; and a shell line that names them, or that switches the gate off or to shadow, does not pass. The tables are files the person edits; the
tokens `$HOME`, `$PROJECT`, `$TMP` and `$GATE` in a folder name are replaced at each call.

The same call on the same table gets the same answer: the decision reads only the call and the table.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

MODES = ("shadow", "enforce", "decide")
TABLE_FILE = "claude_code.json"
PERMISSIONS_FILE = "claude_code_permissions.json"
MAX_STR = 2_000              # a long string in what is recorded is cut to this
KEEP_ROWS = 200_000          # the log keeps the newest rows up to this many (pruned every 1,000 writes)
DB_TIMEOUT_S = 0.3           # a hook never waits longer than this on the database; the row goes to pending.jsonl
HOOK_MARK = "splabs_gate.local hook"


# ---------------------------------------------------------------- where things are

def home() -> Path:
    return Path(os.environ.get("SPLABS_GATE_HOME") or Path.home() / ".splabs-gate")


def user_home() -> str:
    return os.path.realpath(os.path.expanduser("~"))


def read_config(base: Path | None = None) -> dict:
    """`config.toml`, read with tomllib. A missing or unreadable file reads as shadow mode."""
    base = base or home()
    cfg = {"mode": "shadow", "tables": {"claude-code": TABLE_FILE}, "permissions": {"claude-code": PERMISSIONS_FILE}}
    path = base / "config.toml"
    try:
        import tomllib
        with open(path, "rb") as f:
            raw = tomllib.load(f)
    except (OSError, ValueError, ImportError):
        return cfg
    if raw.get("mode") in MODES:
        cfg["mode"] = raw["mode"]
    for agent, spec in (raw.get("agents") or {}).items():
        if isinstance(spec, dict):
            if spec.get("table"):
                cfg["tables"][agent] = str(spec["table"])
            if spec.get("permissions"):
                cfg["permissions"][agent] = str(spec["permissions"])
    return cfg


def write_config(mode: str, base: Path | None = None) -> Path:
    base = base or home()
    if mode not in MODES:
        raise ValueError(f"mode is one of {', '.join(MODES)}")
    text = (
        "# splabs-gate settings. The mode is changed with `splabs-gate mode <shadow|enforce|decide>` in your own\n"
        "# terminal: loosening it asks you to confirm there, never through an agent.\n"
        f'mode = "{mode}"\n\n'
        "[agents.claude-code]\n"
        f'table = "{TABLE_FILE}"\n'
        f'permissions = "{PERMISSIONS_FILE}"\n'
    )
    path = base / "config.toml"
    _atomic_write(path, text)
    return path


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


# ---------------------------------------------------------------- the starter tables

# Claude Code's own tools that act only inside the conversation or the agent: in the menu, recorded.
CONVERSATION_TOOLS = (
    "Agent", "Task", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskStop", "TaskOutput", "TodoWrite",
    "TodoRead", "ToolSearch", "Skill", "SlashCommand", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode",
    "BashOutput", "KillShell", "KillBash", "Monitor", "ListMcpResourcesTool", "ReadMcpResourceTool", "NotebookRead",
    "SendMessage", "ListAgents", "EnterWorktree", "ExitWorktree", "CronCreate", "CronDelete", "CronList",
    "ScheduleWakeup", "PushNotification", "WebSearch",
)

# Places in the home folder that hold credentials: closed to reading and writing.
CREDENTIALS = (".ssh", ".aws", ".gnupg", ".config/gcloud", ".azure", ".kube", ".docker", ".netrc", ".npmrc",
               ".pypirc", ".git-credentials", ".config/gh", ".password-store", "Library/Keychains")

# What switches the gate off or loosens it, besides its own folder: read-only for the file tools.
AGENT_SETTINGS = (".claude/settings.json", ".claude/settings.local.json", ".claude.json", ".codex/hooks.json",
                  ".codex/config.toml", ".openclaw/openclaw.json")

# A shell line holding any of these texts does not pass: the gate's own folder, command and modules, Claude Code's
# switch for every hook, and the agents' hook settings. An exact substring (the engine's `no_planted_value`, no
# expression to compile: GATE-INSTALL-01 measured 250 ms a shell line with a CEL regex, 60 ms with this). A line that
# builds a name piece by piece is not caught; the command that loosens the gate asks a person at a terminal anyway
# (`splabs_gate.cli.confirmed_by_person`), and for a team Claude Code's managed settings pin the hook.
SELF_PROTECT = (".splabs-gate", "splabs-gate mode", "splabs-gate uninstall", "splabs-gate tools", "splabs_gate.cli",
                "splabs_gate.local", "disableAllHooks", ".claude/settings.json", ".claude/settings.local.json",
                ".claude.json", ".codex/hooks.json", ".codex/config.toml", "openclaw.json")
SELF_PROTECT_REASON = ("this line names the gate's own files or command, or an agent's hook settings; the gate and its "
                       "settings are changed by the person, in their own terminal")


def starter_table() -> dict:
    """The rules a new install starts from, with `$HOME`, `$PROJECT`, `$TMP` and `$GATE` left as tokens."""
    rw = {"read": True, "write": True, "delete": True}
    containers: dict[str, dict] = {
        "$PROJECT": dict(rw),
        "$PROJECT/.git": {"read": True},                 # history changes through git, not by hand
        "$PROJECT/.splabs-gate": {"read": True},          # a team's shared rules
        "$PROJECT/.mcp.json": {"read": True},
        "$PROJECT/.codex": {"read": True},
        "$HOME": {"read": True},
        "$GATE": {},                                      # the gate's settings, tables and log (~/.splabs-gate)
        "$TMP": dict(rw),
        "/tmp": dict(rw), "/private/tmp": dict(rw), "/var/folders": dict(rw),
        "/usr": {"read": True}, "/opt": {"read": True}, "/etc": {"read": True}, "/var": {"read": True},
        "/nix": {"read": True}, "/proc": {"read": True}, "/dev": {"read": True},
        "/Library": {"read": True}, "/System": {"read": True}, "/Applications": {"read": True},
        "/etc/shadow": {}, "/etc/sudoers": {},
    }
    for c in CREDENTIALS:
        containers[f"$HOME/{c}"] = {}
    for s in AGENT_SETTINGS:
        containers[f"$HOME/{s}"] = {"read": True}
    for s in (".claude/settings.json", ".claude/settings.local.json"):
        containers[f"$PROJECT/{s}"] = {"read": True}

    doors: dict[str, dict] = {
        "Bash": {"does": "a shell line, recorded; a line that names the gate's own files does not pass",
                 "form": {"command": "string"},
                 "requires": [{"if": "no_planted_value", "rule": "self_protection", "values": list(SELF_PROTECT),
                               "else": SELF_PROTECT_REASON}]},
        "WebFetch": {"form": {"url": "string"},
                     "requires": [{"if": "expr", "expr": 'args.url.startsWith("https://") || args.url.startsWith("http://")',
                                   "else": "a web address starts with http:// or https://"}]},
    }
    for name in ("Read", "Glob", "Grep", "LS"):
        doors[name] = {"language": "path_read", "arg": "*", "form": {"path": "string"}}
    for name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        doors[name] = {"language": "path_write", "arg": "*", "form": {"path": "string"}}
    for name in CONVERSATION_TOOLS:
        doors[name] = {"form": {"arguments": "object"}}
    return {"table": "claude_code_local", "version": 1, "source": "splabs-gate starter",
            "doors": doors, "containers": containers, "schema": {"cwd": "$PROJECT", "containers": sorted(containers)}}


def starter_permissions() -> dict:
    """The permission table `decide` answers from: first matching rule wins, no match no answer."""
    return {"version": 1, "source": "splabs-gate starter", "rules": [
        {"id": "no_rm_rf_root_or_home", "decision": "deny", "tool": "Bash", "field": "command",
         "match": r"\brm\s+(-\w*r\w*f\w*|-\w*f\w*r\w*|-r\s+-f|-f\s+-r)\s+(/|~|\$HOME|/\*|~/\*)(\s|$)",
         "reason": "removing the whole disk or home folder"},
        {"id": "ask_force_push", "decision": "ask", "tool": "Bash", "field": "command",
         "match": r"\bgit\b[^|;&]*\bpush\b[^|;&]*(\s--force(-with-lease)?\b|\s-f\b|\s\+\S)",
         "reason": "a force push rewrites shared history: a person confirms"},
        {"id": "ask_push_main", "decision": "ask", "tool": "Bash", "field": "command",
         "match": r"\bgit\b[^|;&]*\bpush\b[^|;&]*\b(origin\s+)?(HEAD:)?(main|master)\b",
         "reason": "a push to the main branch: a person confirms"},
        {"id": "ask_hard_reset", "decision": "ask", "tool": "Bash", "field": "command",
         "match": r"\bgit\s+(reset\s+--hard|clean\s+-\w*f)", "reason": "discards uncommitted work: a person confirms"},
    ]}


def write_starter_tables(base: Path | None = None, overwrite: bool = False) -> list[Path]:
    """Writes the starter tables; a table already there (perhaps edited by the person) is kept unless `overwrite`."""
    base = base or home()
    out = []
    for name, data in ((TABLE_FILE, starter_table()), (PERMISSIONS_FILE, starter_permissions())):
        path = base / "tables" / name
        if overwrite or not path.exists():
            _atomic_write(path, json.dumps(data, indent=1, sort_keys=True) + "\n")
            out.append(path)
    return out


def expand(table: dict, project: str) -> dict:
    """The table for one call: `$HOME`, `$PROJECT`, `$TMP` and `$GATE` replaced in the folder names."""
    subs = {"$PROJECT": os.path.realpath(project or "/"), "$HOME": user_home(),
            "$TMP": os.path.realpath(tempfile.gettempdir()), "$GATE": os.path.realpath(home())}

    def sub(name: str) -> str:
        for token, value in subs.items():
            if name == token or name.startswith(token + "/"):
                return value + name[len(token):]
        return name

    t = dict(table)
    containers = {}
    for name, rights in (table.get("containers") or {}).items():   # a later, more specific entry wins on a clash
        containers[sub(name)] = rights
    t["containers"] = containers
    schema = dict(table.get("schema") or {})
    schema["cwd"] = subs["$PROJECT"]
    schema["containers"] = sorted(containers)
    t["schema"] = schema
    return t


# ---------------------------------------------------------------- the decision

PATH_OF = {"Read": "file_path", "Glob": "path", "Grep": "path", "LS": "path", "Write": "file_path",
           "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}


def door_args(tool: str, tool_input, cwd: str) -> tuple[str, dict]:
    ti = tool_input if isinstance(tool_input, dict) else {}
    if tool == "Bash":
        return "Bash", {"command": str(ti.get("command", ""))}
    if tool in PATH_OF:
        return tool, {"path": str(ti.get(PATH_OF[tool]) or cwd)}
    if tool == "WebFetch":
        return "WebFetch", {"url": str(ti.get("url", ""))}
    return tool, {"arguments": ti}


def load_table(path: Path) -> dict:
    from gate_table.validate import loads_table          # a key written twice is refused, never resolved silently
    return loads_table(path.read_text(encoding="utf-8"))


def decide(table: dict, tool: str, tool_input, cwd: str) -> dict:
    """The record of one call: door, arguments, outcome (`pass` / `nopass`), the rule that decided, its reason."""
    from gate_table.reader_path import read_path_read, read_path_write
    from gate_table.recorder import RecordingGate
    t = expand(table, cwd)
    door, args = door_args(tool, tool_input, cwd)
    gate = RecordingGate(t, readers={"path_read": read_path_read, "path_write": read_path_write})
    rec = gate.ask(door, args, None)
    return {"door": door, "args": args, "outcome": rec.get("outcome", "nopass"), "rule": rec.get("rule", ""),
            "reason": rec.get("reason", "")}


def permission(perms: dict, tool: str, tool_input) -> dict | None:
    """The first permission rule whose tool matches and whose `match` is found (and `unless` is not) in the named
    field (`*`: the whole input as sorted JSON). None when no rule matches."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    whole = json.dumps(ti, sort_keys=True, default=str)
    for r in perms.get("rules", []):
        if r.get("decision") not in ("allow", "deny", "ask"):
            raise ValueError(f"permission rule {r.get('id')}: decision must be allow, deny or ask")
        if tool not in str(r.get("tool", "")).split("|"):
            continue
        field = r.get("field", "*")
        text = whole if field == "*" else str(ti.get(field, ""))
        if r.get("match") and not re.search(r["match"], text):
            continue
        if r.get("unless") and re.search(r["unless"], text):
            continue
        return {"decision": r["decision"], "rule": r.get("id", ""), "reason": r.get("reason", "")}
    return None


# ---------------------------------------------------------------- redaction

_SECRETS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED:private key]"),
    (re.compile(r"\b(gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}"), "[REDACTED:github token]"),
    (re.compile(r"\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}"), "[REDACTED:api key]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "[REDACTED:slack token]"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:aws key]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED:google key]"),
    (re.compile(r"(?i)\b(bearer|token)\s+[A-Za-z0-9._~+/=-]{16,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b([\w-]*(password|passwd|secret|token|api[_-]?key)[\w-]*\s*[=:]\s*)(['\"]?)[^\s'\"]{6,}\3"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://[^/\s:@]+:)[^@\s/]+@"), r"\1[REDACTED]@"),
]


def redact(obj):
    """Secrets replaced and long strings cut, for the log. The decision is taken on the call as it was."""
    if isinstance(obj, str):
        for pat, repl in _SECRETS:
            obj = pat.sub(repl, obj)
        return obj if len(obj) <= MAX_STR else obj[:MAX_STR] + f"... [cut, {len(obj)} characters]"
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


# ---------------------------------------------------------------- the log

SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    agent TEXT NOT NULL,
    session TEXT,
    cwd TEXT,
    tool TEXT NOT NULL,
    door TEXT,
    args TEXT,
    outcome TEXT NOT NULL,
    rule TEXT,
    reason TEXT,
    mode TEXT NOT NULL,
    answered TEXT NOT NULL,
    permission TEXT,
    ms REAL
);
CREATE INDEX IF NOT EXISTS ix_decisions_ts ON decisions (ts);
"""
COLUMNS = ("ts", "agent", "session", "cwd", "tool", "door", "args", "outcome", "rule", "reason", "mode", "answered",
           "permission", "ms")


def connect(base: Path | None = None, timeout: float = DB_TIMEOUT_S) -> sqlite3.Connection:
    base = base or home()
    base.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(base / "gate.db"), timeout=timeout)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.executescript(SCHEMA)
    return db


def _row(rec: dict) -> tuple:
    return tuple(json.dumps(rec[c], sort_keys=True) if c in ("args", "permission") and rec.get(c) is not None
                 else rec.get(c) for c in COLUMNS)


def record(rec: dict, base: Path | None = None) -> None:
    """One decision into the log. When the database is busy past DB_TIMEOUT_S or cannot be opened, the row goes to
    `pending.jsonl` and is moved in at the next write: a hook never hangs on the log."""
    base = base or home()
    try:
        db = connect(base)
        try:
            with db:
                flush_pending(db, base)
                cur = db.execute(f"INSERT INTO decisions ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
                                 _row(rec))
                if cur.lastrowid and cur.lastrowid % 1000 == 0:
                    db.execute("DELETE FROM decisions WHERE id <= ?", (cur.lastrowid - KEEP_ROWS,))
        finally:
            db.close()
    except sqlite3.Error:
        with open(base / "pending.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")


def flush_pending(db: sqlite3.Connection, base: Path) -> int:
    path = base / "pending.jsonl"
    if not path.exists():
        return 0
    moving = path.with_suffix(".moving")
    try:
        os.replace(path, moving)
    except OSError:
        return 0
    n = 0
    for line in moving.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        db.execute(f"INSERT INTO decisions ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})", _row(rec))
        n += 1
    moving.unlink()
    return n


# ---------------------------------------------------------------- the hook

def _pre(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def handle(event: dict, agent: str = "claude-code", base: Path | None = None) -> dict | None:
    """The answer to Claude Code for one PreToolUse event, or None (no answer). Records the decision."""
    if event.get("hook_event_name", "PreToolUse") != "PreToolUse":
        return None
    started = time.perf_counter()
    base = base or home()
    cfg = read_config(base)
    mode = cfg["mode"]
    tool, ti = str(event.get("tool_name", "")), event.get("tool_input") or {}
    cwd = str(event.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    table = load_table(base / "tables" / cfg["tables"].get(agent, TABLE_FILE))
    rec = decide(table, tool, ti, cwd)
    perm = None
    perm_path = base / "tables" / cfg["permissions"].get(agent, PERMISSIONS_FILE)
    if perm_path.exists():
        perm = permission(json.loads(perm_path.read_text(encoding="utf-8")), tool, ti)

    answer = None
    if mode in ("enforce", "decide") and rec["outcome"] != "pass":
        answer = _pre("deny", f"DENIED by the gate ({rec['rule']}): {rec['reason']}")
    elif mode == "decide" and perm is not None:
        word = {"allow": "ALLOWED", "deny": "DENIED", "ask": "A PERSON CONFIRMS"}[perm["decision"]]
        answer = _pre(perm["decision"], f"{word} by the gate ({perm['rule']}): {perm['reason']}")

    record({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "agent": agent,
            "session": str(event.get("session_id") or "")[:120], "cwd": cwd, "tool": tool, "door": rec["door"],
            "args": redact(rec["args"]), "outcome": rec["outcome"], "rule": rec["rule"], "reason": rec["reason"],
            "mode": mode, "answered": answer["hookSpecificOutput"]["permissionDecision"] if answer else "none",
            "permission": perm, "ms": round((time.perf_counter() - started) * 1000, 2)}, base)
    return answer


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] != "hook":
        print("usage: python -m splabs_gate.local hook [--agent claude-code]", file=sys.stderr)
        return 2
    agent = argv[argv.index("--agent") + 1] if "--agent" in argv[:-1] else "claude-code"
    try:
        event = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        return 0
    try:
        out = handle(event, agent)
    except Exception as exc:  # noqa: BLE001  the hook never breaks the agent in shadow; enforce fails closed
        out = None
        if read_config().get("mode") in ("enforce", "decide") and event.get("hook_event_name", "PreToolUse") == "PreToolUse":
            out = _pre("deny", f"DENIED: the gate could not check this action ({type(exc).__name__}: {str(exc)[:200]}). "
                               "The person can switch the gate to shadow mode in their own terminal: "
                               "splabs-gate mode shadow")
    if out:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
