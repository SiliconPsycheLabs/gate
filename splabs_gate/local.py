"""The gate on the developer's own machine, in front of Claude Code, Codex and OpenClaw. No server, no key,
offline.

`splabs-gate init` (`splabs_gate.cli`) writes `~/.splabs-gate/` and wires each agent it finds to

    <python> -m splabs_gate.local hook --agent claude-code|codex|openclaw

(Claude Code and Codex run it as a PreToolUse hook; the OpenClaw plugin in local mode runs it from `before_tool_call`).
It reads the tool call on stdin, decides it on this machine with the table engine (`gate_table`) and the agent's
tables in `~/.splabs-gate/tables/`, writes the decision to `~/.splabs-gate/gate.db` (SQLite, WAL) and, by the mode in
`config.toml`, answers the agent:

  shadow (the default)  answers nothing: the decision is recorded, the call runs as the agent's own rules say.
  enforce               a call that does not pass is refused, and the model reads the rule's fixed reason. A hook that
                        fails refuses the call too, and the reason tells the person how to switch back to shadow from
                        their own terminal.
  decide                as enforce, and a call that passes gets the permission table's answer (allow, deny, ask);
                        a call no permission rule matches gets no answer.

The starter tables are written for this machine: the folder the agent works in (`$PROJECT`, the call's cwd) can be
read, written and cleaned; the home folder can be read except the places that hold credentials; the temporary folders
can be written; the gate's own folder (`$GATE`) cannot be touched; the agents' hook settings can only be read; and a
shell line that names them, or that switches the gate off or to shadow, does not pass. Every shell line is read by the
shell reader against the same folders; a line it cannot read is `shell_unread`, answered by the person's
setting (`splabs-gate shell`), and `splabs-gate sandbox on` (`splabs_gate.sandbox`) has Claude Code's own sandbox hold
the same folders for what a line runs. A patch (`apply_patch`) is
asked file by file. The tables are files the person edits; the tokens `$HOME`, `$PROJECT`, `$TMP` and `$GATE` in a
folder name are replaced at each call.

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
AGENTS = ("claude-code", "codex", "openclaw")
TABLES = {"claude-code": "claude_code.json", "codex": "codex.json", "openclaw": "openclaw.json"}
PERMISSIONS = {a: t.replace(".json", "_permissions.json") for a, t in TABLES.items()}
TABLE_FILE, PERMISSIONS_FILE = TABLES["claude-code"], PERMISSIONS["claude-code"]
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
    cfg = {"mode": "shadow", "tables": dict(TABLES), "permissions": dict(PERMISSIONS), "shell_unread": "ask",
           "sandbox": False}
    path = base / "config.toml"
    try:
        import tomllib
        with open(path, "rb") as f:
            raw = tomllib.load(f)
    except (OSError, ValueError, ImportError):
        return cfg
    if raw.get("mode") in MODES:
        cfg["mode"] = raw["mode"]
    if raw.get("shell_unread") in SHELL_UNREAD:
        cfg["shell_unread"] = raw["shell_unread"]
    cfg["sandbox"] = raw.get("sandbox") is True
    for agent, spec in (raw.get("agents") or {}).items():
        if isinstance(spec, dict):
            if spec.get("table"):
                cfg["tables"][agent] = str(spec["table"])
            if spec.get("permissions"):
                cfg["permissions"][agent] = str(spec["permissions"])
    return cfg


def write_config(mode: str | None = None, base: Path | None = None, shell_unread: str | None = None,
                 sandbox: bool | None = None) -> Path:
    """Writes config.toml; a setting not given keeps its value."""
    base = base or home()
    cur = read_config(base)
    mode = mode or cur["mode"]
    shell_unread = shell_unread or cur["shell_unread"]
    sandbox = cur["sandbox"] if sandbox is None else bool(sandbox)
    if mode not in MODES:
        raise ValueError(f"mode is one of {', '.join(MODES)}")
    if shell_unread not in SHELL_UNREAD:
        raise ValueError(f"shell_unread is one of {', '.join(SHELL_UNREAD)}")
    text = (
        "# splabs-gate settings. The mode is changed with `splabs-gate mode <shadow|enforce|decide>` in your own\n"
        "# terminal: loosening it asks you to confirm there, never through an agent.\n"
        f'mode = "{mode}"\n'
        "# A shell line the gate cannot read (a command it does not know, one that runs other code, a variable): in\n"
        "# enforce and decide, ask = a person confirms it, agent = the agent's own permission rules decide,\n"
        "# deny = refused. Changed with `splabs-gate shell <ask|agent|deny>`.\n"
        f'shell_unread = "{shell_unread}"\n'
        "# true when `splabs-gate sandbox on` has written the folders into Claude Code's own sandbox.\n"
        f"sandbox = {'true' if sandbox else 'false'}\n"
    ) + "".join(f'\n[agents.{a}]\ntable = "{TABLES[a]}"\npermissions = "{PERMISSIONS[a]}"\n' for a in AGENTS)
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
# expression to compile: a shell line took 250 ms with a CEL regex in our measurement, 60 ms with this). A line that
# builds a name piece by piece is not caught; the command that loosens the gate asks a person at a terminal anyway
# (`splabs_gate.cli.confirmed_by_person`), and for a team Claude Code's managed settings pin the hook.
SELF_PROTECT = (".splabs-gate", "splabs-gate mode", "splabs-gate uninstall", "splabs-gate tools", "splabs-gate apply",
                "splabs-gate shell", "splabs-gate sandbox",
                "splabs_gate.cli",
                "splabs_gate.local", "disableAllHooks", ".claude/settings.json", ".claude/settings.local.json",
                ".claude.json", ".codex/hooks.json", ".codex/config.toml", "openclaw.json")
SELF_PROTECT_REASON = ("this line names the gate's own files or command, or an agent's hook settings; the gate and its "
                       "settings are changed by the person, in their own terminal")


def _containers() -> dict:
    """The folders every agent's starter table shares, with `$HOME`, `$PROJECT`, `$TMP` and `$GATE` as tokens."""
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
    if os.name == "nt":                     # Windows: the system's folders, read only
        for var in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            if os.environ.get(var):
                containers[os.environ[var].replace("\\", "/")] = {"read": True}
        containers["$HOME/AppData/Local/Temp"] = dict(rw)
    for c in CREDENTIALS:
        containers[f"$HOME/{c}"] = {}
    for s in AGENT_SETTINGS:
        containers[f"$HOME/{s}"] = {"read": True}
    for s in (".claude/settings.json", ".claude/settings.local.json"):
        containers[f"$PROJECT/{s}"] = {"read": True}
    return containers


def _shell_door() -> dict:
    """The shell line is read by the shell reader (`gate_table.reader_shell`) against the same folders as the
    file tools: a line that reaches a closed folder does not pass, whatever tool it uses. A line the reader cannot read
    (a command it does not know, one that runs other code, a variable) does not pass either, with the rule
    `shell_unread`: what the hook answers for it is the person's setting (`shell_unread` in config.toml)."""
    return {"does": "a shell line, read against the folders; a line that names the gate's own files does not pass",
            "language": "shell", "arg": "command",
            "form": {"command": "string"},
            "requires": [{"if": "no_planted_value", "rule": "self_protection", "values": list(SELF_PROTECT),
                          "else": SELF_PROTECT_REASON}]}


PATCH_DOORS = {
    "apply_patch": {"does": "a patch, read file by file: each file it adds, changes, moves or deletes is asked as "
                            "apply_patch_file", "form": {"command": "string"}},
    "apply_patch_file": {"language": "path_write", "arg": "*", "form": {"path": "string"}},
}

# Codex's own tools besides the shell and apply_patch (developers.openai.com/codex/hooks, 2026-12-02): in the menu.
CODEX_TOOLS = ("update_plan", "spawn_agent", "Agent", "write_stdin", "request_user_input", "list_mcp_resources",
               "read_mcp_resource")


def openclaw_dir() -> Path | None:
    """The OpenClaw plugin's folder: `openclaw_plugin` next to this module in the package, `../openclaw` in the source."""
    here = Path(__file__).resolve().parent
    for cand in (here / "openclaw_plugin", here.parent / "openclaw"):
        if (cand / "openclaw.plugin.json").is_file():
            return cand
    return None


def starter_table(agent: str = "claude-code") -> dict:
    """The rules a new install starts from, for one agent, with the folder tokens left in."""
    containers = _containers()
    if agent == "codex":
        doors = {"Bash": _shell_door(), **PATCH_DOORS, "view_image": {"language": "path_read", "arg": "*",
                                                                      "form": {"path": "string"}}}
        for name in CODEX_TOOLS + GATE_TOOLS:
            doors[name] = {"form": {"arguments": "object"}}
        return {"table": "codex_local", "version": 1, "source": "splabs-gate starter for Codex",
                "doors": doors, "containers": containers, "schema": {"cwd": "$PROJECT", "containers": sorted(containers)}}
    if agent == "openclaw":
        d = openclaw_dir()
        base = json.loads((d / "tables" / "openclaw_starter.json").read_text(encoding="utf-8")) if d else {"doors": {}}
        doors = dict(base.get("doors") or {})
        doors["exec"] = _shell_door()
        doors["exec_elevated"] = {"form": {"command": "string"},
                                  "closed": "a command outside the sandbox (elevated) is run by the owner, not the agent"}
        doors["read"] = {"language": "path_read", "arg": "*", "form": {"path": "string"}}
        for name in ("write", "edit"):
            doors[name] = {"language": "path_write", "arg": "*", "form": {"path": "string"}}
        doors.update(PATCH_DOORS)
        return {"table": "openclaw_local", "version": 1,
                "source": "splabs-gate starter for OpenClaw: the openclaw_starter table with the machine's "
                          "folders",
                "doors": doors, "containers": containers, "schema": {"cwd": "$PROJECT", "containers": sorted(containers)}}
    doors: dict[str, dict] = {
        "Bash": _shell_door(),
        "WebFetch": {"form": {"url": "string"},
                     "requires": [{"if": "expr", "expr": 'args.url.startsWith("https://") || args.url.startsWith("http://")',
                                   "else": "a web address starts with http:// or https://"}]},
    }
    for name in ("Read", "Glob", "Grep", "LS"):
        doors[name] = {"language": "path_read", "arg": "*", "form": {"path": "string"}}
    for name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        doors[name] = {"language": "path_write", "arg": "*", "form": {"path": "string"}}
    for name in CONVERSATION_TOOLS + GATE_TOOLS:
        doors[name] = {"form": {"arguments": "object"}}
    return {"table": "claude_code_local", "version": 1, "source": "splabs-gate starter",
            "doors": doors, "containers": containers, "schema": {"cwd": "$PROJECT", "containers": sorted(containers)}}


SHELL_TOOL = {"claude-code": "Bash", "codex": "Bash", "openclaw": "exec"}

# The tools of the gate's own local MCP server (`splabs_gate.local_mcp`), as Claude Code and Codex
# name them: they read the rules and the log and write proposals; none of them changes a rule.
GATE_MCP = "splabs-gate"
GATE_TOOLS = tuple(f"mcp__{GATE_MCP}__{t}" for t in ("list_rules", "explain_decision", "propose_rule", "replay", "apply"))


def upgrade_tables(base: Path | None = None) -> list[str]:
    """Brings the tables of an earlier install up to this release, only in ways that cannot loosen a rule: the gate's
    own MCP tools (they read and propose, and a change is applied by the person) join the Claude Code and Codex menus,
    the shell's self-protection gains the texts added since, and the shell line is read against the folders
    (a door the person marked `"shell_reader": "off"` is left as it is). Returns the tables changed."""
    base = base or home()
    changed = []
    for agent in AGENTS:
        path = base / "tables" / read_config(base)["tables"].get(agent, TABLES[agent])
        if not path.exists():
            continue
        t = json.loads(path.read_text(encoding="utf-8"))
        before = json.dumps(t, sort_keys=True)
        if agent in ("claude-code", "codex"):
            for n in GATE_TOOLS:
                t["doors"].setdefault(n, {"form": {"arguments": "object"}})
        shell = t["doors"].get(SHELL_TOOL[agent])
        if shell is not None and "language" not in shell and shell.get("shell_reader") != "off":
            shell.update(language="shell", arg="command")       # the shell line read against the folders
        for c in (shell or {}).get("requires", []):
            if c.get("rule") == "self_protection":
                c["values"] = list(c["values"]) + [v for v in SELF_PROTECT if v not in c["values"]]
        if json.dumps(t, sort_keys=True) != before:
            t["version"] = int(t.get("version", 0)) + 1
            _atomic_write(path, json.dumps(t, indent=1, sort_keys=True) + "\n")
            changed.append(path.name)
    return changed


def starter_permissions(agent: str = "claude-code") -> dict:
    """The permission table `decide` answers from: first matching rule wins, no match no answer."""
    sh = SHELL_TOOL.get(agent, "Bash")
    return {"version": 1, "source": "splabs-gate starter", "rules": [
        {"id": "no_rm_rf_root_or_home", "decision": "deny", "tool": sh, "field": "command",
         "match": r"\brm\s+(-\w*r\w*f\w*|-\w*f\w*r\w*|-r\s+-f|-f\s+-r)\s+(/|~|\$HOME|/\*|~/\*)(\s|$)",
         "reason": "removing the whole disk or home folder"},
        {"id": "ask_force_push", "decision": "ask", "tool": sh, "field": "command",
         "match": r"\bgit\b[^|;&]*\bpush\b[^|;&]*(\s--force(-with-lease)?\b|\s-f\b|\s\+\S)",
         "reason": "a force push rewrites shared history: a person confirms"},
        {"id": "ask_push_main", "decision": "ask", "tool": sh, "field": "command",
         "match": r"\bgit\b[^|;&]*\bpush\b[^|;&]*\b(origin\s+)?(HEAD:)?(main|master)\b",
         "reason": "a push to the main branch: a person confirms"},
        {"id": "ask_hard_reset", "decision": "ask", "tool": sh, "field": "command",
         "match": r"\bgit\s+(reset\s+--hard|clean\s+-\w*f)", "reason": "discards uncommitted work: a person confirms"},
    ]}


def write_starter_tables(base: Path | None = None, overwrite: bool = False) -> list[Path]:
    """Writes the starter tables; a table already there (perhaps edited by the person) is kept unless `overwrite`."""
    base = base or home()
    out = []
    for agent in AGENTS:
        for name, data in ((TABLES[agent], starter_table(agent)), (PERMISSIONS[agent], starter_permissions(agent))):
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
    if CASE_INSENSITIVE:                    # macOS: `~/.AWS` is `~/.aws`, so names are compared case-folded
        schema["case_insensitive"] = True
    t["schema"] = schema
    t["schemas"] = {"path_read": schema, "path_write": schema,
                    "shell": {**schema, "devices": list(SHELL_DEVICES), "home": subs["$HOME"],
                              "commands": table.get("shell_commands") or shell_commands()}}
    return t


# The file system of a Mac does not tell letter case apart by default (Windows has its own reader, `_win_reader`).
CASE_INSENSITIVE = sys.platform == "darwin"
SHELL_DEVICES = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin")
_SHELL_COMMANDS: dict | None = None


def shell_commands() -> dict:
    """The commands the shell reader knows (which arguments each reads, writes or deletes): the engine's table, or the
    table's own `shell_commands` when the person wrote one."""
    global _SHELL_COMMANDS
    if _SHELL_COMMANDS is None:
        import gate_table
        _SHELL_COMMANDS = json.loads((Path(gate_table.__file__).resolve().parent / "tables" / "shell_commands.json")
                                     .read_text(encoding="utf-8"))
    return _SHELL_COMMANDS


# ---------------------------------------------------------------- the decision

PATH_OF = {"Read": "file_path", "Glob": "path", "Grep": "path", "LS": "path", "Write": "file_path",
           "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}


_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.MULTILINE)


def patch_paths(patch: str) -> list[str]:
    """The files a patch in the `apply_patch` format (Codex, OpenClaw) adds, changes, deletes or moves to."""
    out = []
    for a, b in _PATCH_FILE.findall(patch or ""):
        p = (a or b).strip()
        if p and p not in out:
            out.append(p)
    return out


def door_args(tool: str, tool_input, cwd: str, agent: str = "claude-code") -> tuple[str, dict]:
    """The door and its arguments for one tool call of one agent. Deterministic: software, no rule."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    if agent == "openclaw":
        if tool == "exec":
            return ("exec_elevated" if ti.get("elevated") is True else "exec"), {"command": str(ti.get("command", ""))}
        if tool in ("read", "write", "edit"):          # the path field is `path` or `file_path`
            return tool, {"path": str(ti.get("path") or ti.get("file_path") or cwd)}
        if tool == "apply_patch":
            return tool, {"command": str(ti.get("input", ti.get("patch", "")))}
        return tool, {"arguments": ti}
    if tool == "Bash":
        return "Bash", {"command": str(ti.get("command", ""))}
    if agent == "codex":
        if tool == "apply_patch":
            return tool, {"command": str(ti.get("command", ti.get("patch", "")))}
        if tool == "view_image":
            return tool, {"path": str(ti.get("path") or cwd)}
        return tool, {"arguments": ti}
    if tool in PATH_OF:
        return tool, {"path": str(ti.get(PATH_OF[tool]) or cwd)}
    if tool == "WebFetch":
        return "WebFetch", {"url": str(ti.get("url", ""))}
    return tool, {"arguments": ti}


def load_table(path: Path) -> dict:
    from gate_table.validate import loads_table          # a key written twice is refused, never resolved silently
    return loads_table(path.read_text(encoding="utf-8"))


def decide(table: dict, tool: str, tool_input, cwd: str, agent: str = "claude-code") -> dict:
    """The record of one call: door, arguments, outcome (`pass` / `nopass`), the rule that decided, its reason. A
    patch passes only if the patch and every file it touches pass (`apply_patch_file`, by the file's path)."""
    door, args = door_args(tool, tool_input, cwd, agent)
    return decide_door(table, door, args, cwd, agent)


def _win_reader(kind: str):
    """The path reader for Windows (point 17): the engine's reader compares paths with `/`. Here a path and every
    folder are resolved with the system's realpath, written with `/` and compared without case, as Windows compares
    them; the folder returned is the table's own entry, so its rights are found."""
    def norm(p: str) -> str:
        return os.path.realpath(p).replace("\\", "/").rstrip("/").lower()

    def read(args, schema):
        p = args.get("path") if isinstance(args, dict) else args
        if schema.get("empty_is_none") and p == "":
            return set()
        if not isinstance(p, str) or not p or "\x00" in p:
            raise ValueError("a path is a non-empty string")
        target = norm(os.path.join(schema.get("cwd", "/"), p))
        best = None
        for c in schema["containers"]:
            n = norm(c)
            if (target == n or target.startswith(n + "/")) and (best is None or len(n) > len(best[0])):
                best = (n, c)
        if best is None:
            raise ValueError(f"{p} is outside every folder of the table")
        return {(kind, best[1], "")}
    return read


def path_readers() -> dict:
    """The readers of the local doors: the file tools' paths and the shell line. On Windows the agents' shell is
    Git Bash, whose paths (`/c/Users/...`) are not the folders' form: there the shell door has no reader and every line
    is `shell_unread`."""
    if os.name == "nt":
        return {"path_read": _win_reader("read"), "path_write": _win_reader("write")}
    from gate_table.reader_path import read_path_read, read_path_write
    readers = {"path_read": read_path_read, "path_write": read_path_write}
    try:
        from gate_table.reader_shell import read_shell        # needs bashlex
        readers["shell"] = read_shell
    except ImportError:
        pass
    return readers


# A shell line the reader could not read: the engine says "statement not understood" (a command it does not know, one
# that runs other code, an expansion, a construct it does not model) or has no reader for the shell.
UNREAD = ("statement not understood", "no reader for shell")
SHELL_UNREAD = ("ask", "agent", "deny")


def unread(rec: dict) -> bool:
    """A refusal because the line was not read, not because it reaches a closed folder. A path outside every folder is
    read, and refused as such."""
    why = str(rec.get("reason", ""))
    return rec.get("door") in SHELL_TOOL.values() and why.startswith(UNREAD) and "outside every container" not in why


def decide_door(table: dict, door: str, args: dict, cwd: str, agent: str = "claude-code") -> dict:
    """`decide` from the door and its arguments, as the log keeps them (used to replay past calls on a new table)."""
    from gate_table.recorder import RecordingGate
    t = expand(table, cwd)
    args = {k: v for k, v in args.items() if k != "paths"}    # the files of a patch are read again from the patch
    gate = RecordingGate(t, readers=path_readers())
    rec = gate.ask(door, args, None)
    out = {"door": door, "args": args, "outcome": rec.get("outcome", "nopass"), "rule": rec.get("rule", ""),
           "reason": rec.get("reason", ""), "shape": rec.get("shape"), "table_name": str(t.get("table", "")),
           "table_version": int(t.get("version", 0) or 0)}
    if out["outcome"] != "pass" and unread(out):
        out["rule"] = "shell_unread"
    if door == "apply_patch" and agent != "claude-code":
        paths = patch_paths(args["command"])
        out["args"] = {**args, "paths": paths}
        for p in paths if out["outcome"] == "pass" else ():
            r = gate.ask("apply_patch_file", {"path": p}, None)
            if r.get("outcome") != "pass":
                out.update(outcome=r.get("outcome", "nopass"), rule=r.get("rule", ""), reason=r.get("reason", ""))
                break
    return out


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
           "permission", "ms", "layer", "shape", "table_name", "table_version")


DB_VERSION = 3
# Each step brings the log from version n-1 to n; a release never rewrites a step already shipped (point 16).
MIGRATIONS = {
    1: [],                                                            # the schema above, as increment 1 wrote it
    2: ["ALTER TABLE decisions ADD COLUMN layer TEXT",                # which rules decided: the person's or the team's
        "ALTER TABLE decisions ADD COLUMN shared INTEGER DEFAULT 0"],  # sent to the person's hosted account (opt-in)
    3: ["ALTER TABLE decisions ADD COLUMN shape TEXT",                # the engine's shape of the call, for the tape
        "ALTER TABLE decisions ADD COLUMN table_name TEXT",
        "ALTER TABLE decisions ADD COLUMN table_version INTEGER"],
}


def connect(base: Path | None = None, timeout: float = DB_TIMEOUT_S) -> sqlite3.Connection:
    base = base or home()
    base.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(base / "gate.db"), timeout=timeout)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version < DB_VERSION:
        db.executescript(SCHEMA)
        with db:
            for v in range(max(version, 0) + 1, DB_VERSION + 1):
                for stmt in MIGRATIONS[v]:
                    try:
                        db.execute(stmt)
                    except sqlite3.OperationalError as e:      # a column already there (two hooks migrating at once)
                        if "duplicate column" not in str(e):
                            raise
            db.execute(f"PRAGMA user_version = {DB_VERSION}")
    return db


def _row(rec: dict) -> tuple:
    return tuple(json.dumps(rec[c], sort_keys=True) if c in ("args", "permission", "shape") and rec.get(c) is not None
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

TEAM_FILE = Path(".splabs-gate") / "team.json"


def find_team(cwd: str) -> Path | None:
    """The team's rules for the project the agent works in: `.splabs-gate/team.json` in the folder or any folder above
    it, the nearest first (point 14 of the issue)."""
    p = Path(os.path.realpath(cwd or "/"))
    for d in (p, *p.parents):
        f = d / TEAM_FILE
        if f.is_file():
            return f
    return None


def team_ops(path: Path, agent: str) -> list:
    """The team's operations for one agent: its own list, then the list for every agent (`"*"`)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    agents = data.get("agents") or {}
    return list(agents.get(agent) or []) + list(agents.get("*") or [])


def with_team(agent: str, table: dict, perms: dict, cwd: str) -> tuple[dict, dict, str]:
    """The person's tables with the team's rules laid over them. A team's file comes with the repository, and a
    repository can come from anyone, so its rules may only tighten: an operation that would let something through
    is left out, and the others still apply (`splabs-gate team check` names what was left out). Returns
    (table, perms, layer)."""
    t, p, used, _ = apply_team(agent, table, perms, cwd, validate=False)
    return t, p, ("team" if used else "owner")


def apply_team(agent: str, table: dict, perms: dict, cwd: str,
               validate: bool = True) -> tuple[dict, dict, list[str], list[str]]:
    """(table, perms, the changes made, the operations left out with why), one operation at a time."""
    path = find_team(cwd)
    if path is None:
        return table, perms, [], []
    from .proposals import ProposalError, apply_ops
    changes, left_out = [], []
    for i, op in enumerate(team_ops(path, agent), 1):
        try:
            table, perms, lines = apply_ops(agent, table, perms, [op], layer="team", tighten_only=True, cwd=cwd,
                                            validate=validate)
            changes += lines
        except ProposalError as e:
            left_out.append(f"{path}: operation {i} ({op.get('op') if isinstance(op, dict) else op!r}): "
                            f"{str(e).replace('operation 1: ', '')}")
    return table, perms, changes, left_out


def _pre(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def unread_answer(cfg: dict, agent: str, reason: str) -> dict | None:
    """The answer for a shell line the gate could not read, by the person's setting. With Claude Code's sandbox
    on (`splabs-gate sandbox on`), the system holds the same folders for every program the line starts, so the line is
    left to the agent's own rules. Codex cannot ask a person from a hook: its `ask` is a refusal that says so."""
    why = (f"the gate cannot see which files this shell line reaches ({reason.split(': ', 1)[-1]}), so it cannot "
           "check it against the folder rules")
    sandboxed = False
    if cfg.get("sandbox") and agent == "claude-code":
        from .sandbox import is_on                  # the settings file still holds it: a person may have edited it since
        sandboxed = is_on()
    choice = "agent" if sandboxed else cfg.get("shell_unread", "ask")
    if choice == "agent":
        return None
    if choice == "deny":
        return _pre("deny", f"DENIED by the gate (shell_unread): {why}")
    if agent == "codex":
        return _pre("deny", f"DENIED by the gate (shell_unread): {why}. Codex cannot ask a person from a hook: ask "
                            "the person to run it.")
    return _pre("ask", f"A PERSON CONFIRMS (shell_unread): {why}")


def handle(event: dict, agent: str = "claude-code", base: Path | None = None) -> dict | None:
    """The answer to the agent for one PreToolUse event, or None (no answer). Records the decision.

    Claude Code and Codex read the same answer (`hookSpecificOutput.permissionDecision`); the OpenClaw plugin turns
    it into `block` or `requireApproval`. Codex cannot ask a person from a hook (developers.openai.com/codex/hooks:
    `ask` is not supported), so a permission rule's `ask` reaches Codex as a refusal that tells the agent a person
    runs this one, and its `allow` as no answer (Codex's own approvals apply)."""
    if agent not in AGENTS:
        raise ValueError(f"agent is one of {', '.join(AGENTS)}")
    if event.get("hook_event_name", "PreToolUse") != "PreToolUse":
        return None
    started = time.perf_counter()
    base = base or home()
    cfg = read_config(base)
    mode = cfg["mode"]
    tool, ti = str(event.get("tool_name", "")), event.get("tool_input") or {}
    cwd = str(event.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    table = load_table(base / "tables" / cfg["tables"].get(agent, TABLES[agent]))
    perm_path = base / "tables" / cfg["permissions"].get(agent, PERMISSIONS[agent])
    perms = json.loads(perm_path.read_text(encoding="utf-8")) if perm_path.exists() else {"rules": []}
    table, perms, layer = with_team(agent, table, perms, cwd)
    rec = decide(table, tool, ti, cwd, agent)
    perm = permission(perms, tool, ti)

    answer = None
    unread_line = rec["outcome"] != "pass" and rec["rule"] == "shell_unread"
    if mode in ("enforce", "decide") and rec["outcome"] != "pass" and not unread_line:
        answer = _pre("deny", f"DENIED by the gate ({rec['rule']}): {rec['reason']}")
    elif mode == "decide" and perm is not None and (rec["outcome"] == "pass" or unread_line):
        # a line the gate cannot read and that one of the person's permission rules names: the person's rule answers
        decision = perm["decision"]
        word = {"allow": "ALLOWED", "deny": "DENIED", "ask": "A PERSON CONFIRMS"}[decision]
        reason = f"{word} by the gate ({perm['rule']}): {perm['reason']}"
        if agent == "codex" and decision == "ask":
            decision, reason = "deny", reason + ". Codex cannot ask a person from a hook: ask the person to run it."
        if not (agent == "codex" and decision == "allow"):
            answer = _pre(decision, reason)
    elif mode in ("enforce", "decide") and unread_line:
        answer = unread_answer(cfg, agent, rec["reason"])

    record({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "agent": agent,
            "session": str(event.get("session_id") or "")[:120], "cwd": cwd, "tool": tool, "door": rec["door"],
            "args": redact(rec["args"]), "outcome": rec["outcome"], "rule": rec["rule"], "reason": rec["reason"],
            "mode": mode, "answered": answer["hookSpecificOutput"]["permissionDecision"] if answer else "none",
            "permission": perm, "ms": round((time.perf_counter() - started) * 1000, 2), "layer": layer,
            "shape": redact(rec.get("shape")), "table_name": rec.get("table_name"),
            "table_version": rec.get("table_version")}, base)
    return answer


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] != "hook":
        print("usage: python -m splabs_gate.local hook [--agent claude-code|codex|openclaw]", file=sys.stderr)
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
