"""The gate on the developer's own machine, in front of Claude Code, Codex and OpenClaw. No server, no key,
offline.

`splabs-gate init` (`splabs_gate.cli`) writes `~/.splabs-gate/` and wires each agent it finds to

    <python> -m splabs_gate.local hook --agent claude-code|codex|openclaw

(Claude Code and Codex run it as a PreToolUse hook; the OpenClaw plugin in local mode runs it from `before_tool_call`).
It reads the tool call on stdin, decides it on this machine with the gate version 4 (`gate_table.v4`) and the
agent's tables in `~/.splabs-gate/tables/`, writes the decision to `~/.splabs-gate/gate.db` (SQLite, WAL) and, by the mode in
`config.toml`, answers the agent:

  shadow (the default)  answers nothing: the decision is recorded, the call runs as the agent's own rules say.
  enforce               a call that does not pass is refused, and the model reads the rule's fixed reason. A hook that
                        fails refuses the call too, and the reason tells the person how to switch back to shadow from
                        their own terminal.
  decide                as enforce, and a call that passes gets the permission table's answer (allow, deny, ask);
                        a call no permission rule matches gets no answer.
In enforce and decide a call the table sends to a person (a shell line, a patch) is asked to the person; Codex cannot
ask from a hook, so there it is refused and the model reads that a person runs it.

The starter tables are written for this machine: the folder the agent works in (`$PROJECT`, the call's cwd) can be
read, written and cleaned; the home folder can be read except the places that hold credentials; the temporary folders
can be written; the gate's own folder (`$GATE`) cannot be touched; the agents' hook settings can only be read; and a
shell line that names them, or that switches the gate off or to shadow, does not pass. The gate reads no shell and keeps
no sandbox: every other shell line, and a patch, goes to a person, unless one of the person's permission rules names
it (those rules are lines of the same table). The tables are files the person edits, in folders and tools; at each call
they are compiled to version 4 lines (`compiled`), with the tokens `$HOME`, `$PROJECT`, `$TMP` and `$GATE` replaced.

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
    cfg = {"mode": "shadow", "tables": dict(TABLES), "permissions": dict(PERMISSIONS)}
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
        f'mode = "{mode}"\n'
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
    """A shell line goes to a person: the gate reads no shell. A line that names the gate's own files, its
    command or an agent's hook settings does not pass (`self_protection`)."""
    return {"does": "a shell line: it goes to a person; a line that names the gate's own files does not pass",
            "language": "shell", "arg": "command",
            "form": {"command": "string"},
            "requires": [{"if": "no_planted_value", "rule": "self_protection", "values": list(SELF_PROTECT),
                          "else": SELF_PROTECT_REASON}]}


PATCH_DOORS = {
    "apply_patch": {"does": "a patch: it goes to a person, the gate does not read it", "language": "shell",
                    "arg": "command", "form": {"command": "string"}},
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
        base = json.loads((d / "tables" / "openclaw_starter_source.json").read_text(encoding="utf-8")) if d else {"doors": {}}
        doors = dict(base.get("doors") or {})
        doors["exec"] = _shell_door()
        doors["exec_elevated"] = {"form": {"command": "string"},
                                  "closed": "a command outside the sandbox (elevated) is run by the owner, not the agent"}
        for name in OPENCLAW_READS:
            doors[name] = {"language": "path_read", "arg": "*", "form": {"path": "string"}}
        for name in OPENCLAW_WRITES:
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

# OpenClaw's tools read by their `path` (or `file_path`) against the folders of the machine: the file tools, `ls`, and
# the file-transfer tools of a paired machine (OpenClaw 2026.12.5), whose absolute path is held to the same folders.
OPENCLAW_READS = ("read", "ls", "file_fetch", "dir_fetch", "dir_list")
OPENCLAW_WRITES = ("write", "edit", "file_write")
PERSON = "person"           # a door of the OpenClaw source table every action of which goes to a person


def to_person(doors: dict, v4: dict) -> dict:
    """The doors marked `person` written as tools that ask a person (`ask`, after their checks): the source table's
    word, kept by the gate version 4 table and by the local table alike."""
    for name, d in (doors or {}).items():
        if isinstance(d, dict) and d.get(PERSON) and name in v4.get("tools", {}) and "closed" not in v4["tools"][name]:
            v4["tools"][name]["ask"] = str(d[PERSON])
    return v4


def openclaw_starter_v4() -> dict:
    """The hosted gate's OpenClaw starter table (`tables/openclaw_starter.json`), built from the source table: its
    doors converted to the gate version 4, a door marked `person` asks a person, and `exec` sends its command to a
    person while its `elevated` stays closed. Written with `python -m splabs_gate.local openclaw-starter`."""
    from gate_table.v4.convert_table import Converter
    d = openclaw_dir()
    if d is None:
        raise FileNotFoundError("the OpenClaw plugin's folder is missing from this install")
    src = json.loads((d / "tables" / "openclaw_starter_source.json").read_text(encoding="utf-8"))
    v4 = to_person(src["doors"], Converter(src).table())
    ex = v4["tools"]["exec"]
    ex["about"] = "a shell line or a patch: it goes to a person, the gate keeps no sandbox"
    ex["fields"]["arguments"] = {
        "type": "object", "required": True, "other_keys": {"any": True, "list": True},
        "fields": {"command": {"about": "read by a person: the gate does not read a shell value",
                               "rules": [{"ask": {"wildcard": "*"}}]}}}
    v4["source"] = ("openclaw_starter_source.json written for the gate version 4 by "
                    "splabs_gate.local.openclaw_starter_v4: a shell command, a patch, code to run, the terminal, the "
                    "desktop and what writes outside go to a person")
    return v4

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
    t["schema"] = schema
    return t


# ---------------------------------------------------------------- the decision

PATH_OF = {"Read": "file_path", "Glob": "path", "Grep": "path", "LS": "path", "Write": "file_path",
           "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}


def door_args(tool: str, tool_input, cwd: str, agent: str = "claude-code") -> tuple[str, dict]:
    """The door and its arguments for one tool call of one agent. Deterministic: software, no rule."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    if agent == "openclaw":
        if tool == "exec":
            return ("exec_elevated" if ti.get("elevated") is True else "exec"), {"command": str(ti.get("command", ""))}
        if tool in OPENCLAW_READS or tool in OPENCLAW_WRITES:     # the path field is `path` or `file_path`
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


def decide(table: dict, tool: str, tool_input, cwd: str, agent: str = "claude-code", perms: dict | None = None,
           base: Path | None = None) -> dict:
    """The record of one call: door, arguments, outcome (`pass` / `nopass`, with `ask` when it goes to a person), the
    rule that decided, its reason. `perms`: the person's permission rules, decided as lines of the same table. `base`:
    the gate's home, where the hook keeps what makes the next call fast (`checked_tables`, the CEL parser)."""
    door, args = door_args(tool, tool_input, cwd, agent)
    return decide_door(table, door, args, cwd, agent, perms, base)


def _fold(v4: dict, perms: dict | None) -> None:
    """The person's permission rules written as lines of the same table, so one engine decides: a rule that
    refuses or asks goes first on its field, a rule that allows goes just before the line that sends the field to a
    person (it never opens what the folders or the gate's own protection close). Its reason and id are the line's
    fixed reason. A rule on the whole input (`*`) is not a line on a field and stays outside."""
    lead = {}                                # the table's own denies (the gate's protection, blocked texts) stay first
    for tool in v4["tools"].values():
        for f in (tool.get("fields") or {}).values():
            rules = f.get("rules") or []
            lead[id(f)] = next((i for i, x in enumerate(rules) if "deny" not in x), len(rules))
    for r in reversed((perms or {}).get("rules") or []):
        field, m, u = r.get("field", "*"), r.get("match"), r.get("unless")
        if field == "*" or r.get("decision") not in ("allow", "deny", "ask") or any('"' in (x or "") for x in (m, u)):
            continue
        flags = "" if r.get("case") == "exact" else "(?i)"
        expr = " && ".join(([f'value.matches(r"{flags}{m}")'] if m else []) +
                           ([f'!value.matches(r"{flags}{u}")'] if u else [])) or "true"
        line = {r["decision"]: {"expr": expr}, "else": f"{r.get('reason') or 'the person rule'} ({r.get('id', '')})"}
        for name in str(r.get("tool", "")).split("|"):
            f = ((v4["tools"].get(name) or {}).get("fields") or {}).get(field)
            if not f or "rules" not in f:
                continue
            if r["decision"] != "allow":
                f["rules"].insert(lead.get(id(f), 0), line)
                continue
            at = next((i for i, x in enumerate(f["rules"]) if "ask" in x and x["ask"] == {"wildcard": "*"}), None)
            if at is not None:
                f["rules"].insert(at, line)


def compiled(table: dict, cwd: str, perms: dict | None = None) -> dict:
    """The person's table for one call, as a table of the gate version 4: the folder tokens replaced, every
    folder written as lines on the path (most specific first, `/..` denied), the texts the shell may not name as deny
    lines, and the shell line and a patch sent to a person. Deterministic: the same table and folder, the same lines."""
    from gate_table.v4.convert_table import Converter
    if (table or {}).get("gate") == 4:                   # a table written for the engine is read as it is: the folder
        t = v4 = json.loads(json.dumps(table))           # keys added below are not keys of a version 4 table, and the
    else:                                                # person's rules are folded into a copy, never into theirs
        t = expand(table, cwd)
        v4 = to_person(t.get("doors"), Converter(t).table())
    _fold(v4, perms)
    v4["version"] = int(t.get("version", 0) or 0)
    return v4


# What the hook keeps between calls, so a call costs about a Python start and not a table read (defect of 2026-12-08:
# about 180 ms a call, most of it CEL). Neither changes an answer: a table is checked whole before its hash is kept,
# and the parser is the one celpy builds, saved and loaded back. Both live in the gate's home, which the gate's own
# lines protect from the agent like the tables themselves (the parser file is a pickle, read as code is).
CHECKED_TABLES = "checked_tables.json"
CHECKED_KEEP = 64
_CEL_KEYS = ('"expr"', '"conditions"', '"result_conditions"', '"bind"', '"requires"', '"moves"')


def table_hash(t: dict) -> str:
    """The hash of a compiled table and of the engine that reads it: a new engine checks every table again."""
    import hashlib
    from gate_table import __version__
    return hashlib.sha256((__version__ + json.dumps(t, sort_keys=True, default=str)).encode()).hexdigest()


def _checked(base: Path) -> list:
    try:
        got = json.loads((base / CHECKED_TABLES).read_text(encoding="utf-8"))
        return [h for h in got if isinstance(h, str)] if isinstance(got, list) else []
    except (OSError, ValueError):
        return []


def _keep_checked(base: Path, h: str) -> None:
    """Adds a hash (the newest kept last, at most CHECKED_KEEP). Written whole and renamed: a reader never sees half a
    file. Two hooks writing at once may drop one hash, which only means that table is checked once more."""
    hashes = [x for x in _checked(base) if x != h][-(CHECKED_KEEP - 1):] + [h]
    try:
        base.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=base, prefix=".checked.")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(hashes, f)
        os.replace(tmp, base / CHECKED_TABLES)
    except OSError:
        pass                                             # not kept: the next call checks the table again


def cel_parser(base: Path) -> None:
    """celpy's parser, built once and kept in the gate's home: building it takes about 70 ms a process, loading it
    about 7. It is the parser celpy itself builds (`CELParser()`), saved with lark's own `save` and loaded with `load`,
    so no option of it is written here; the file name carries a hash of celpy's parser code and grammar, and the
    versions of lark and Python."""
    try:
        import hashlib
        import celpy.celparser as cp
        import lark
    except ImportError:
        return                                           # no CEL: the engine says so when an expression is read
    if cp.CELParser.CEL_PARSER is not None:
        return
    here = Path(cp.__file__)                             # the grammar and the code that builds the parser from it
    key = hashlib.sha256(b"|".join([here.read_bytes(), (here.parent / "cel.lark").read_bytes(),
                                    lark.__version__.encode(), str(sys.version_info[:2]).encode()])).hexdigest()[:16]
    path = base / f"cel_parser.{key}.lark"
    try:
        with open(path, "rb") as f:
            cp.CELParser.CEL_PARSER = lark.Lark.load(f)
        return
    except Exception:  # noqa: BLE001  missing or unreadable: built again below
        cp.CELParser.CEL_PARSER = None
    cp.CELParser()
    try:
        base.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=base, prefix=".cel_parser.")
        with os.fdopen(fd, "wb") as f:
            cp.CELParser.CEL_PARSER.save(f)
        os.replace(tmp, path)
    except OSError:
        pass


def decide_door(table: dict, door: str, args: dict, cwd: str, agent: str = "claude-code", perms: dict | None = None,
                base: Path | None = None) -> dict:
    """`decide` from the door and its arguments, as the log keeps them (used to replay past calls on a new table). An
    answer that goes to a person (a shell line, a patch) is `nopass` with `ask` and the rule `person`.

    With `base` (the hook), a table whose hash is in `checked_tables.json` is not checked again (`checked=True`), and
    a table not yet there is checked whole first: one with a problem is never kept, and the engine refuses it as
    always. CEL is imported only when the table is checked or the tool's own lines read an expression."""
    from gate_table import manager_v4
    t = compiled(table, cwd, perms)
    args = {k: v for k, v in args.items() if k != "paths"}
    checked = False
    if base is not None:
        h = table_hash(t)
        checked = h in _checked(base)
        tool = json.dumps((t.get("tools") or {}).get(door) or {})
        if not checked or any(k in tool for k in _CEL_KEYS):
            cel_parser(base)
        if not checked:
            from gate_table.v4.engine import problems
            if not problems(t):
                _keep_checked(base, h)
                checked = True
    rec, _ = manager_v4.decide(t, {"tool": door, "args": args}, None, None, checked=checked)
    out = {"door": door, "args": args, "outcome": rec.get("outcome", "nopass"), "rule": rec.get("rule", ""),
           "reason": rec.get("reason", ""), "shape": rec.get("shape"), "table_name": str(t.get("table", "")),
           "table_version": int(t.get("version", 0) or 0)}
    out["rule"] = _rule_name(t, door, out)
    if rec.get("ask"):
        out.update(ask=True, rule=out["rule"] if out["rule"] != rec.get("rule") else "person")
    return out


_RULE_ID = re.compile(r"\(([\w:./~$-]+)\)$")


def _rule_name(t: dict, door: str, out: dict) -> str:
    """The name of what decided, for the log, `tools`, `explain` and the proposals: the id a line gives at the end of
    its reason (a folder's right, a blocked text, a person's permission rule), `menu` for a tool the table does not
    name, `<tool>:closed`, and for a path that no line allows, a path outside every folder."""
    why = str(out.get("reason", ""))
    if out["outcome"] == "pass":
        return ""
    if why == f"the tool {door} is not in the table":
        return "menu"
    tdef = (t.get("tools") or {}).get(door) or {}
    if "closed" in tdef:
        return f"{door}:closed"
    m = _RULE_ID.search(why)
    if m:
        return m.group(1)
    if why.endswith("no line allows this value") and door in PATH_OF.values() | PATH_OF.keys() | {"read", "write", "edit", "view_image"}:
        return "outside every folder of the table"
    return out.get("rule", "")


def permission(perms: dict, tool: str, tool_input) -> dict | None:
    """The first permission rule whose tool matches and whose `match` is found (and `unless` is not) in the named
    field (`*`: the whole input as sorted JSON), in any letters unless the rule says `"case": "exact"`. None when no
    rule matches."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    whole = json.dumps(ti, sort_keys=True, default=str)
    for r in perms.get("rules", []):
        if r.get("decision") not in ("allow", "deny", "ask"):
            raise ValueError(f"permission rule {r.get('id')}: decision must be allow, deny or ask")
        if tool not in str(r.get("tool", "")).split("|"):
            continue
        field = r.get("field", "*")
        text = whole if field == "*" else str(ti.get(field, ""))
        flags = 0 if r.get("case") == "exact" else re.IGNORECASE    # letter case: the engine's one rule (3.4.0)
        if r.get("match") and not re.search(r["match"], text, flags):
            continue
        if r.get("unless") and re.search(r["unless"], text, flags):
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


def person_answer(agent: str, reason: str) -> dict:
    """An action the table sends to a person (a shell line, a patch). Codex cannot ask a person from a hook: there it is
    refused, and the model reads that a person runs it."""
    if agent == "codex":
        return _pre("deny", f"DENIED by the gate (person): {reason}. Codex cannot ask a person from a hook: ask "
                            "the person to run it.")
    return _pre("ask", f"A PERSON CONFIRMS, by the gate: {reason}")


def _without_rule(reason: str, rule: str) -> str:
    """The reason without the rule's id at its end, for a message that already names the rule (it is said once)."""
    tail = f" ({rule})"
    return reason[: -len(tail)] if rule and reason.endswith(tail) else reason


def denied(rule: str, reason: str) -> str:
    """The refusal the agent reads, naming the rule once: when the engine's own reason is all the rule there is (a
    field the table does not declare, a tool it does not name), the reason alone."""
    why = _without_rule(reason, rule)
    return f"DENIED by the gate: {why}" if not rule or rule == why[:200] else f"DENIED by the gate ({rule}): {why}"


def project_folder(event: dict, agent: str) -> str:
    """The folder the agent works in (the tables' `$PROJECT`), from the host and never from a field the model writes.

    Claude Code and Codex put the session's folder in the hook event (`cwd`). The OpenClaw plugin puts there the agent's
    workspace from the owner's OpenClaw configuration; it never reads a tool's `workdir`. For OpenClaw there is no
    fallback: an event without an absolute folder is refused (in enforce and decide), since the process's own folder is
    not the agent's and `/` would open the whole disk."""
    cwd = str(event.get("cwd") or "")
    if agent == "openclaw":
        if not cwd or not os.path.isabs(cwd):
            raise ValueError("the OpenClaw event names no workspace folder, so the project folder is unknown")
        return cwd
    return cwd or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()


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
    cwd = project_folder(event, agent)
    table = load_table(base / "tables" / cfg["tables"].get(agent, TABLES[agent]))
    perm_path = base / "tables" / cfg["permissions"].get(agent, PERMISSIONS[agent])
    perms = json.loads(perm_path.read_text(encoding="utf-8")) if perm_path.exists() else {"rules": []}
    table, perms, layer = with_team(agent, table, perms, cwd)
    rec = decide(table, tool, ti, cwd, agent, perms, base)
    perm = permission(perms, tool, ti)

    answer = None
    asked = bool(rec.get("ask"))
    if mode in ("enforce", "decide") and rec["outcome"] != "pass" and not asked:
        answer = _pre("deny", denied(rec["rule"], rec["reason"]))
    elif mode == "decide" and perm is not None and rec["outcome"] == "pass":
        decision = perm["decision"]
        word = {"allow": "ALLOWED", "deny": "DENIED", "ask": "A PERSON CONFIRMS"}[decision]
        reason = f"{word} by the gate ({perm['rule']}): {perm['reason']}"
        if agent == "codex" and decision == "ask":
            decision, reason = "deny", reason + ". Codex cannot ask a person from a hook: ask the person to run it."
        if not (agent == "codex" and decision == "allow"):
            answer = _pre(decision, reason)
    elif mode in ("enforce", "decide") and asked:
        answer = person_answer(agent, rec["reason"])

    record({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "agent": agent,
            "session": str(event.get("session_id") or "")[:120], "cwd": cwd, "tool": tool, "door": rec["door"],
            "args": redact(rec["args"]), "outcome": rec["outcome"], "rule": rec["rule"], "reason": rec["reason"],
            "mode": mode, "answered": answer["hookSpecificOutput"]["permissionDecision"] if answer else "none",
            "permission": perm, "ms": round((time.perf_counter() - started) * 1000, 2), "layer": layer,
            "shape": redact(rec.get("shape")), "table_name": rec.get("table_name"),
            "table_version": rec.get("table_version")}, base)
    return answer


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "openclaw-starter":
        print(json.dumps(openclaw_starter_v4(), indent=1, sort_keys=True))
        return 0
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
