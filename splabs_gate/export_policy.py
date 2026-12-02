"""A gate table written in a vendor's own rule language, where that language states the rule exactly.

A gateway or an agent's own permission system can refuse a call by the tool's name before anything else runs: a tool
the table closes is refused there too, so it stays refused even when the gate cannot be reached, and it is not listed to
the agent at all (agentgateway filters `tools/list` by its authorization rules). That is all those languages state
exactly. What depends on a call's arguments (a folder, a recipient, an amount, a record of the company) is not exported:
the gate decides it, as the gateway's external authorizer or the agent's hook, and each such tool is listed.

    to_agentgateway(table) -> ({"mcpAuthorization": {"rules": [...]}}, notes)
    to_claude_code(table, prefix="mcp__server__") -> ({"permissions": {"deny": [...]}}, notes)

    python -m splabs_gate.export_policy table.json agentgateway|claude-code [prefix]
"""
import json
import sys


def _doors(table):
    for name, d in sorted((table.get("doors") or {}).items()):
        yield name, d


def _decided_by_gate(d):
    return bool(d.get("requires") or d.get("language") or d.get("bind") or d.get("lock"))


def to_agentgateway(table):
    """Authorization rules allowing by name every tool the table does not close; a closed tool has no rule, so the
    gateway refuses it and does not list it."""
    rules, notes = [], []
    for name, d in _doors(table):
        if "closed" in d:
            continue
        rules.append(f"mcp.tool.name == {json.dumps(name)}")
        if _decided_by_gate(d):
            notes.append(f"{name}: allowed by name here; its arguments are decided by the gate (external authorizer)")
    closed = [n for n, d in _doors(table) if "closed" in d]
    if closed:
        notes.append(f"closed by name at the gateway, and not listed: {', '.join(closed)}")
    return {"mcpAuthorization": {"rules": rules}}, notes


def to_claude_code(table, prefix="mcp__server__"):
    """A deny rule for every tool the table closes; what depends on arguments stays with the gate's hook."""
    deny, notes = [], []
    for name, d in _doors(table):
        if "closed" in d:
            deny.append(prefix + name)
        elif _decided_by_gate(d):
            notes.append(f"{prefix}{name}: decided by the gate's hook (its arguments)")
    return {"permissions": {"deny": deny}}, notes


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    table = json.load(open(argv[0]))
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
