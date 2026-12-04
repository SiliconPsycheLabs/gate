"""A team's Claude Code permission rules read into a gate table of version 4.

A customer starts from what it already has. The `permissions` block of a Claude Code settings file (`allow`, `deny`,
`ask`) is compiled, with no hand in between, into lines on the values of each tool's call: Claude Code's rules are
string comparisons already, and the gate keeps them so, in its own order (deny, then ask, then allow; a value no
line names does not pass). What a line also lets through is listed with it (`widen`): `Bash(git diff:*)` allows every
line that starts with `git diff`, options included; the person narrows it or accepts it.

How each rule is read:
- `Bash(cmd:*)`: a command line that is `cmd` or starts with `cmd `; `Bash(cmd)`: exactly that line.
- `Read`, `Edit`, `Write` (bare): the working folder. `Read(path)` / `Edit(path)`: that file or folder, `**` and `*`
  as the wildcard `*`. Claude Code's path forms: `//abs` an absolute path, `~/x` the home folder, `/x`, `./x` and `x`
  from the folder of the settings. A `Read` rule covers reading; an `Edit` rule covers `Edit`, `Write`, `MultiEdit`
  and `NotebookEdit`, and a `Read` deny closes those too. `..`, `./` and `//` inside a path are denied first.
- `WebFetch(domain:x)`: a web address on the host x. `WebSearch`, `mcp__server__tool` and other tools: the tool opens.
- `ask`: the same lines, answered by a person.

    python -m splabs_gate.claude_code_settings .claude/settings.json --cwd . > table.json
    python -m splabs_gate.claude_code_settings --hook .claude/settings.json     # as a PreToolUse hook

    from splabs_gate.claude_code_settings import from_settings
    table, notes = from_settings(settings["permissions"], cwd)
"""
import json
import os
import re
import sys

READS = ("Read", "Glob", "Grep", "LS")
WRITES = ("Edit", "Write", "MultiEdit", "NotebookEdit")
PATH_FIELD = {"Read": "file_path", "Edit": "file_path", "Write": "file_path", "MultiEdit": "file_path",
              "NotebookEdit": "notebook_path", "Glob": "path", "Grep": "path", "LS": "path"}
OTHER_FIELDS = {"Bash": ("description", "timeout", "run_in_background", "dangerouslyDisableSandbox"),
                "Read": ("offset", "limit", "pages"), "Write": ("content",),
                "Edit": ("old_string", "new_string", "replace_all"), "MultiEdit": ("edits",),
                "NotebookEdit": ("new_source", "cell_id", "cell_type", "edit_mode"),
                "Glob": ("pattern",), "Grep": ("pattern", "glob", "type", "output_mode", "-i", "-n", "-A", "-B", "-C",
                                               "context", "head_limit", "offset", "multiline"),
                "LS": ("ignore",), "WebFetch": ("prompt",)}
RULE = re.compile(r"^([A-Za-z_][\w-]*)(?:\((.*)\))?$")
ODD = {"else": "a path is written plainly, without .., ./ or //"}
WORD = {"deny": 0, "ask": 1, "allow": 2}


def _path(spec, cwd):
    """(the operand, the operator) for a path of a rule: a folder written with `**` covers what is under it."""
    s = spec.strip()
    if s.startswith("//"):
        p = s[1:]
    elif s.startswith("~/"):
        p = os.path.expanduser(s)
    else:
        p = os.path.join(cwd, s[2:] if s.startswith("./") else s.lstrip("/"))
    if p.endswith("/**"):
        p = p[:-3]
        return ([p, p + "/*"], "wildcard") if "*" in p else ((p, p + "/"), "folder")
    p = p.replace("**", "*")
    return (p, "wildcard") if "*" in p else ((p, p + "/"), "folder")


def _lines(word, operand, how):
    if how == "folder":
        return [{word: {"equals": operand[0]}}, {word: {"starts_with": operand[1]}}]
    return [{word: {how: operand}}]


def from_settings(perms, cwd):
    """(the table, the notes): the notes say what a rule could not state exactly, and what each wide line also lets
    through."""
    from gate_table.v4.widen import also_lets_through
    cwd = os.path.realpath(cwd)
    lines = {}                                   # (tool, field) -> [(order, line)]
    opened, notes, hosts = set(), [], {}

    def add(tools, field, word, ls):
        for t in tools:
            lines.setdefault((t, field), []).extend((WORD[word], x) for x in ls)
            opened.add(t)

    for word in ("deny", "ask", "allow"):
        for rule in perms.get(word) or []:
            m = RULE.match(str(rule).strip())
            if not m:
                notes.append(f"{word} {rule}: not a rule the import reads")
                continue
            tool, spec = m.group(1), m.group(2)
            if tool == "Bash":
                if spec is None:
                    add(["Bash"], "command", word, [{word: {"wildcard": "*"}}])
                elif spec.endswith(":*"):
                    cmd = spec[:-2].strip()
                    ls = [{word: {"equals": cmd}}, {word: {"starts_with": cmd + " "}}]
                    add(["Bash"], "command", word, ls)
                    if word != "deny":
                        shown = also_lets_through(ls[1])
                        if shown:
                            notes.append(f"{word} {rule}: also lets through " + "; ".join(x for x, _ in shown[:3]))
                else:
                    add(["Bash"], "command", word, [{word: {"equals": spec.strip()}}])
            elif tool in ("Read",) + WRITES:
                tools = (READS + WRITES if word == "deny" else READS) if tool == "Read" else WRITES
                if spec is None:
                    operand, how = (cwd, cwd + "/"), "folder"
                else:
                    operand, how = _path(spec, cwd)
                for t in tools:
                    add([t], PATH_FIELD[t], word, _lines(word, operand, how))
            elif tool == "WebFetch":
                if spec and spec.startswith("domain:"):
                    host = spec[len("domain:"):].strip().lower()
                    pat = re.escape(host).replace("\\*", "[a-z0-9.-]*")
                    add(["WebFetch"], "url", word, [{word: {"expr": f"value.matches(r'(?i)^https?://{pat}(:[0-9]{{1,5}})?([/?#].*)?$')"}}])
                    hosts[host] = word
                elif spec is None:
                    add(["WebFetch"], "url", word, [{word: {"wildcard": "*"}}])
                else:
                    notes.append(f"{word} {rule}: not exact")
            else:
                if spec is not None:
                    notes.append(f"{word} {rule}: the words in brackets are not read; the tool as a whole")
                if word == "allow":
                    opened.add(tool)
                elif word == "deny":
                    opened.discard(tool)
                else:
                    lines.setdefault((tool, None), []).append((1, None))
                    opened.add(tool)
    tools = {}
    for t in sorted(opened):
        fields = {f: {"any": True} for f in OTHER_FIELDS.get(t, ())}
        judged = [k for k in lines if k[0] == t and k[1]]
        if not judged and t not in PATH_FIELD and t not in ("Bash", "WebFetch"):
            spec = {"fields": {"arguments": {"type": "object", "fields": {}, "other_keys": {"any": True, "list": True}}}}
            if (t, None) in lines:
                spec["ask"] = "a person answers this tool (ask in the settings)"
            tools[t] = spec
            continue
        for _, f in judged:
            ordered = [x for _, x in sorted(lines[(t, f)], key=lambda o: o[0])]
            if f != "command" and f != "url":
                ordered = [{"deny": {"contains": ["/..", "/./", "//"]}, **ODD}] + ordered
            fields[f] = {"required": f in ("command", "url", "file_path", "notebook_path"), "rules": ordered}
        tools[t] = {"fields": fields}
    table = {"gate": 4, "table": "claude_code_settings", "version": 1,
             "source": "imported from a Claude Code settings file (permissions)", "tools": tools}
    if any(t in tools for t in ("Read",) + WRITES) and not perms.get("allow"):
        notes.append("no allow rule: every file tool is closed")
    return table, notes


JUDGED = {"Bash": "command", "Read": "file_path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
          "WebFetch": "url"}


def decide_event(perms, ev):
    """A Claude Code PreToolUse event decided against the imported table: None (it passes), or (the answer, the
    reason) with the answer `deny` or `ask`. Only the tools the import reads are judged; any other tool is left to
    Claude Code's own permission system."""
    from gate_table.v4.engine import Gate
    tool = str(ev.get("tool_name", ""))
    if tool not in JUDGED:
        return None
    table, _ = from_settings(perms, ev.get("cwd") or os.getcwd())
    if tool not in table["tools"]:
        return "deny", f"{tool} is not a tool the settings allow"
    ti = ev.get("tool_input") or {}
    got = Gate(table).answer(tool, {k: v for k, v in ti.items() if k in table["tools"][tool]["fields"]})
    return None if got["outcome"] == "pass" else ("ask" if got["outcome"] == "ask" else "deny", got["reason"])


def hook(settings_path, stdin=None, stdout=None):
    """`python -m splabs_gate.claude_code_settings --hook .claude/settings.json` as a PreToolUse hook: the team's own
    rules as lines of the gate. A call that does not pass is denied, one an `ask` rule names is asked to a person; one
    that passes is left to Claude Code's own rules as well, so both must allow it."""
    ev = json.load(stdin or sys.stdin)
    perms = json.load(open(settings_path)).get("permissions") or {}
    try:
        why = decide_event(perms, ev)
    except Exception as x:                     # anything the gate cannot decide does not pass
        why = ("deny", f"the gate could not decide this call: {type(x).__name__}")
    if why:
        json.dump({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": why[0],
                                          "permissionDecisionReason": f"Gate: {why[1]}"}}, stdout or sys.stdout)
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
