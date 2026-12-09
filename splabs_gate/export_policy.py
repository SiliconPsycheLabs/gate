"""A gate table written in a vendor's own rule language, where that language states the rule exactly.

A gateway or an agent's own permission system can refuse a call by the tool's name before anything else runs: a tool
the table closes is refused there too, so it stays refused even when the gate cannot be reached, and it is not listed to
the agent at all (agentgateway filters `tools/list` by its authorization rules). That is all those languages state
exactly. What depends on a call's arguments (a folder, a recipient, an amount, a record of the company) is not exported:
the gate decides it, as the gateway's external authorizer or the agent's hook, and each such tool is listed.

The table is the gate's version 4 format (`tools`). On version 4 every tool that is not
closed is decided on its arguments by the gate: an argument the tool does not declare does not pass, even when every
declared field is `"any": true`. A closed tool may still have one exact action opened by a person at the gate; a name
rule exported for it refuses that action at the gateway too, so the notes say so. A table of the earlier format
(`doors`, still written by `agentgateway_policy` before its conversion) is read as before.

    to_agentgateway(table) -> ({"mcpAuthorization": {"rules": [...]}}, notes)
    to_claude_code(table, prefix="mcp__server__") -> ({"permissions": {"deny": [...]}}, notes)

    python -m splabs_gate.export_policy table.json agentgateway|claude-code [prefix]

For a table whose tool names are already Claude Code's own (`Bash`, `mcp__github__create_issue`), pass an empty prefix.
"""
import json
import sys


def _tools(table):
    """(name, spec, v4) for every tool, sorted by name. A table with neither `tools` nor `doors` is not a gate table:
    exporting it would write rules that allow nothing and deny nothing, so it is refused."""
    if isinstance(table.get("tools"), dict):
        return [(n, d, True) for n, d in sorted(table["tools"].items())]
    if isinstance(table.get("doors"), dict):
        return [(n, d, False) for n, d in sorted(table["doors"].items())]
    raise ValueError('not a gate table: it has no "tools" (version 4) and no "doors" (the earlier format)')


def _decided_by_gate(d, v4):
    if v4:
        return True     # version 4: the argument names at least, and every field's checks and lines
    return bool(d.get("requires") or d.get("language") or d.get("bind") or d.get("lock"))


def _closed_note(name, d, v4):
    if not v4:
        return None
    roles = f" (opened_by: {', '.join(d['opened_by'])})" if d.get("opened_by") else ""
    return f"{name}: closed by name; a person's opening of one of its actions at the gate{roles} does not pass this rule"


def _ask(d, v4):
    return "; every call goes to a person" if v4 and "ask" in d else ""


def to_agentgateway(table):
    """Authorization rules allowing by name every tool the table does not close; a closed tool has no rule, so the
    gateway refuses it and does not list it."""
    rules, notes, closed = [], [], []
    for name, d, v4 in _tools(table):
        if "closed" in d:
            closed.append(name)
            note = _closed_note(name, d, v4)
            if note:
                notes.append(note)
            continue
        rules.append(f"mcp.tool.name == {json.dumps(name)}")
        if _decided_by_gate(d, v4):
            notes.append(f"{name}: allowed by name here; its arguments are decided by the gate (external authorizer)"
                         + _ask(d, v4))
    if closed:
        notes.append(f"closed by name at the gateway, and not listed: {', '.join(closed)}")
    return {"mcpAuthorization": {"rules": rules}}, notes


def to_claude_code(table, prefix="mcp__server__"):
    """A deny rule for every tool the table closes; what depends on arguments stays with the gate's hook."""
    deny, notes = [], []
    tools = _tools(table)
    for name, d, v4 in tools:
        if "closed" in d:
            deny.append(prefix + name)
            note = _closed_note(prefix + name, d, v4)
            if note:
                notes.append(note)
        elif _decided_by_gate(d, v4):
            notes.append(f"{prefix}{name}: decided by the gate's hook (its arguments)" + _ask(d, v4))
    if isinstance(table.get("tools"), dict):
        notes.append("a tool the table does not name is refused by the gate's hook: Claude Code's deny rules cannot "
                     "state every tool but these")
    return {"permissions": {"deny": deny}}, notes


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    with open(argv[0], encoding="utf-8") as f:
        table = json.load(f)
    if argv[1] == "agentgateway":
        out, notes = to_agentgateway(table)
        import yaml
        sys.stdout.write(yaml.safe_dump(out, sort_keys=False))
    else:
        out, notes = to_claude_code(table, argv[2] if len(argv) > 2 else "mcp__server__")
        json.dump(out, sys.stdout, indent=1)
    for n in notes:
        print("left to the gate: " + n if "decided by the gate" in n else n, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
