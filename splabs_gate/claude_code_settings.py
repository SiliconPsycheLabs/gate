"""A team's Claude Code permission rules read into a gate table.

A customer starts from what it already has. The `permissions` block of a Claude Code settings file (`allow`, `deny`,
`ask`) is compiled, with no hand in between, into a table the gate engine (`gate_table`) decides: the same tools, the
same folders, the same commands and domains, but decided by what an action does (the shell, path and URL readers), not
by how its text begins. What a rule says that the table cannot state exactly is listed, never dropped in silence.

How each rule is read:
- `Read`, `Edit`, `Write` (bare): the working folder is readable, or writable. `Read(path)` / `Edit(path)` with a
  path or a `**` glob: that file or folder; in `deny`, a `Read` rule closes it, an `Edit` rule leaves it read-only.
  Claude Code's path forms: `//abs` an absolute path, `~/x` the home folder, `/x` and `./x` and `x` from the folder
  of the settings (the working folder here). A pattern inside a name (`src/**/*.ts`) is listed and left closed.
- `Bash(cmd:*)`, `Bash(cmd sub:*)`, `Bash(cmd)`: the command (for git, the subcommand) is one the shell may run;
  `deny` removes it. Which of its options read, write or run code is the reader's business, from the table of known
  commands; a command the table does not know stays closed. The shell reaches files with the rights the file rules
  give. Words of a rule beyond the command and subcommand are listed as not narrowed.
- `WebFetch(domain:x)`: the host x may be fetched. `WebSearch`, `mcp__server__tool`: the door opens.
- `ask`: kept for a person; listed, not opened.

    python -m splabs_gate.claude_code_settings .claude/settings.json --cwd . > table.json
    python -m splabs_gate.claude_code_settings --hook .claude/settings.json     # as a PreToolUse hook

    from splabs_gate.claude_code_settings import from_settings
    table, notes = from_settings(settings["permissions"], cwd)
"""
import copy
import json
import os
import re
import sys
from pathlib import Path


FOLD = sys.platform in ("darwin", "win32")      # file systems that do not tell letter case apart
FILE_TOOLS = {"Read": "read", "Edit": "write", "Write": "write", "MultiEdit": "write", "NotebookEdit": "write"}
RULE = re.compile(r"^([A-Za-z_][\w-]*)(?:\((.*)\))?$")


def _path(spec, cwd):
    s = spec.strip()
    if s.startswith("//"):
        p = s[1:]
    elif s.startswith("~/"):
        p = os.path.expanduser(s)
    else:
        p = os.path.join(cwd, s.lstrip("/"))
    glob = p.endswith("/**") or p.endswith("/*")
    p = re.sub(r"/\*\*?$", "", p)
    if any(ch in p for ch in "*?["):
        return None, glob
    return os.path.normpath(p), glob


def _known_commands():
    import gate_table
    return json.load(open(Path(gate_table.__file__).resolve().parent / "tables" / "shell_commands.json"))


def from_settings(perms, cwd, shell_commands=None):
    shell_commands = shell_commands or _known_commands()
    cwd = os.path.realpath(cwd)
    notes, conts, hosts, doors = [], {}, {}, {}
    allowed_cmds, denied_cmds, subs = set(), set(), {}

    def cont(p):
        return conts.setdefault(p, {})

    rules = [("allow", r) for r in perms.get("allow", [])] + [("deny", r) for r in perms.get("deny", [])]
    for r in perms.get("ask", []):
        notes.append(f"ask {r}: a person answers; not opened by the table")
    # bare file rules first, so a narrower rule always lands on top of them
    rules.sort(key=lambda x: "(" in x[1])
    for kind, rule in rules:
        m = RULE.match(rule.strip())
        if not m:
            notes.append(f"{kind} {rule}: not a rule the import reads")
            continue
        tool, spec = m.group(1), m.group(2)
        if tool in FILE_TOOLS:
            right = FILE_TOOLS[tool]
            target = cwd if spec in (None, "", "**", "./**") else None
            if target is None:
                target, _ = _path(spec, cwd)
                if target is None:
                    notes.append(f"{kind} {rule}: a pattern inside a name; not exact")
                    continue
            c = cont(target)
            if kind == "allow":
                c["read"] = True
                if right == "write":
                    c["write"] = True
            else:
                if right == "read":
                    c.clear()
                    c["closed"] = True
                else:
                    c["no_write"] = True
            doors.setdefault("Read", True)
            if right == "write":
                doors.setdefault("Write", True)
                doors.setdefault("Edit", True)
        elif tool == "Bash":
            if spec is None or spec in ("", "*"):
                if kind == "allow":
                    allowed_cmds.add("*")
                    doors["Bash"] = True
                else:
                    denied_cmds.add("*")
                continue
            words = spec[:-2].split() if spec.endswith(":*") else spec.split()
            if not words:
                continue
            name = words[0]
            spec_c = shell_commands["commands"].get(name) or {}
            sub = words[1] if len(words) > 1 and "subcommands" in spec_c and not words[1].startswith("-") else None
            extra = words[1 + (sub is not None):]
            if kind == "allow":
                allowed_cmds.add(name)
                if sub:
                    subs.setdefault(name, set()).add(sub)
                doors["Bash"] = True
                if extra:
                    notes.append(f"allow {rule}: the words {' '.join(extra)!r} are not narrowed; the reader decides each option")
                if not spec.endswith(":*") and len(words) > 1 + (sub is not None):
                    notes.append(f"allow {rule}: an exact line; the table allows the command with any arguments the reader accepts")
            else:
                if sub:
                    subs.setdefault("-" + name, set()).add(sub)
                else:
                    denied_cmds.add(name)
        elif tool == "WebFetch":
            if spec and spec.startswith("domain:"):
                if kind == "allow":
                    hosts[spec[len("domain:"):].strip().lower()] = {"connect": True}
                    doors["WebFetch"] = True
                else:
                    hosts.pop(spec[len("domain:"):].strip().lower(), None)
            elif spec is None and kind == "allow":
                notes.append("allow WebFetch: every host; the table opens no host it cannot name")
            else:
                notes.append(f"{kind} {rule}: not exact")
        elif tool == "WebSearch" or tool.startswith("mcp__"):
            if kind == "allow":
                doors[tool] = True
            else:
                doors.pop(tool, None)
        else:
            notes.append(f"{kind} {rule}: a tool the import does not know; left closed")

    # the containers: the rights a rule gives, a denied write kept read-only
    final = {}
    for p, c in conts.items():
        if c.get("closed"):
            final[p] = {}
            continue
        r = {}
        if c.get("read"):
            r["read"] = True
        if c.get("write") and not c.get("no_write"):
            r["write"] = True
        if c.get("no_write") and not c.get("read"):
            parent = next((q for q in sorted(conts, key=len, reverse=True) if q != p and p.startswith(q + "/")), None)
            if parent and conts[parent].get("read"):
                r["read"] = True
        final[p] = r
    # the shell's commands: those the rules allow, less those they deny
    cmds = copy.deepcopy(shell_commands)
    if "*" not in allowed_cmds:
        keep = {n: s for n, s in cmds["commands"].items() if n in allowed_cmds}
        unknown = sorted(allowed_cmds - set(cmds["commands"]) - set(cmds["no_paths"]))
        for n in unknown:
            notes.append(f"Bash {n}: not a command the reader knows; closed")
        cmds["no_paths"] = [n for n in cmds["no_paths"] if n in allowed_cmds]
        cmds["commands"] = keep
    for n in denied_cmds - {"*"}:
        cmds["commands"].pop(n, None)
        cmds["no_paths"] = [x for x in cmds["no_paths"] if x != n]
    for n, ss in subs.items():
        if n.startswith("-"):
            spec_c = cmds["commands"].get(n[1:])
            for s in ss:
                (spec_c or {}).get("subcommands", {}).pop(s, None)
        elif n in cmds["commands"]:
            cmds["commands"][n]["subcommands"] = {s: v for s, v in cmds["commands"][n]["subcommands"].items() if s in ss}
    if "*" in denied_cmds:
        doors.pop("Bash", None)

    paths = sorted(final)
    out_doors = {}
    if "Bash" in doors:
        out_doors["Bash"] = {"language": "shell", "arg": "command", "form": {"command": "string"}}
    if "Read" in doors:
        out_doors["Read"] = {"language": "path_read", "arg": "file_path", "form": {"file_path": "string"}}
    if "Write" in doors:
        out_doors["Write"] = {"language": "path_write", "arg": "file_path", "form": {"file_path": "string", "content": "string"}}
        out_doors["Edit"] = {"language": "path_write", "arg": "file_path",
                             "form": {"file_path": "string", "old_string": "string", "new_string": "string"}}
    if "WebFetch" in doors:
        out_doors["WebFetch"] = {"language": "url", "arg": "url", "form": {"url": "string", "prompt": "string"}}
    for d in doors:
        if d == "WebSearch" or d.startswith("mcp__"):
            out_doors[d] = {"form": {}}
            notes.append(f"{d}: opened with an empty form; its real form comes from the server's tool list")
    table = {"table": "imported_claude_code", "containers": {**final, **hosts},
             "schemas": {"shell": {"cwd": cwd, "containers": paths, "devices": ["/dev/null"], "commands": cmds,
                                   "case_insensitive": FOLD},
                         "path_read": {"cwd": cwd, "containers": paths, "case_insensitive": FOLD},
                         "path_write": {"cwd": cwd, "containers": paths, "case_insensitive": FOLD}},
             "doors": out_doors,
             "source": "imported from a Claude Code settings file (permissions)"}
    return table, notes


JUDGED = {"Bash": "command", "Read": "file_path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
          "WebFetch": "url"}


def decide_event(perms, ev):
    """A Claude Code PreToolUse event decided against the imported table: None (it passes) or the reason. Only the tools
    the import reads are judged here; any other tool is left to Claude Code's own permission system."""
    from gate_table.engine import Gate
    from gate_table.reader_path import read_path_read, read_path_write
    from gate_table.reader_shell import read_shell
    from gate_table.reader_url import read_url
    tool = str(ev.get("tool_name", ""))
    if tool not in JUDGED:
        return None
    table, _ = from_settings(perms, ev.get("cwd") or os.getcwd())
    door = "Edit" if tool == "MultiEdit" else tool
    if door not in table["doors"]:
        return f"{tool} is not a tool the settings allow"
    ti = ev.get("tool_input") or {}
    args = {k: ti.get(k, "") if isinstance(ti.get(k, ""), str) else json.dumps(ti.get(k)) for k in table["doors"][door]["form"]}
    table["empty_allowed"] = True
    g = Gate(table, readers={"shell": read_shell, "path_read": read_path_read, "path_write": read_path_write, "url": read_url})
    return g.form(door, args) or g.decide(door, args, None)


def hook(settings_path, stdin=None, stdout=None):
    """`python -m splabs_gate.claude_code_settings --hook .claude/settings.json` as a PreToolUse hook: the team's own
    rules, decided by what each call does. A call that does not pass is denied with its reason; one that passes is left
    to Claude Code's own rules as well, so both must allow it."""
    ev = json.load(stdin or sys.stdin)
    perms = json.load(open(settings_path)).get("permissions") or {}
    try:
        why = decide_event(perms, ev)
    except Exception as x:                     # anything the gate cannot decide does not pass
        why = f"the gate could not decide this call: {type(x).__name__}"
    if why:
        json.dump({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                          "permissionDecisionReason": f"Gate: {why}"}}, stdout or sys.stdout)
    return 0


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Read a Claude Code settings file into a gate table")
    ap.add_argument("settings")
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--hook", action="store_true", help="run as a Claude Code PreToolUse hook (the event on stdin)")
    a = ap.parse_args(argv)
    if a.hook:
        return hook(a.settings)
    perms = json.load(open(a.settings)).get("permissions") or {}
    table, notes = from_settings(perms, a.cwd)
    json.dump(table, sys.stdout, indent=1)
    for n in notes:
        print("not exact: " + n, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
