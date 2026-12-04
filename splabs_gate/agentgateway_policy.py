"""An agentgateway MCP policy read into a gate table.

A company that runs agentgateway in front of its MCP servers has written its intent in agentgateway's two rule languages
for MCP: `mcpAuthorization` (CEL over the tool's name: which tools may be called) and `mcpGuardrails` expression
processors (CEL over the call, a reject when the condition holds). Read as written, those rules judge the text of an
argument (`path.startsWith("/data/")` lets `/data/../etc/passwd` through; `to.endsWith("@northwind.example")` refuses
`CFO@NORTHWIND.EXAMPLE` and lets a second recipient through). This compiles the policy, with no hand in between, into a
table of the gate version 4 (lines on the values, `gate_table.v4.convert_table`): a path prefix becomes lines on the
path, the path under the folder and a path with `/..` in it denied first (the value is never resolved); a recipient
domain becomes lines on every recipient, one plain address each (letters, digits, `.`, `_`, `-`), compared in lower
case. What the import cannot state exactly is listed, never dropped; a rule it does not recognise is kept as a CEL
condition on the call, decided as written.

Recognised forms (whitespace and quotes as agentgateway writes them):
- authorization: `mcp.tool.name == "T"`, `mcp.tool.name in ["T", ...]`: the tool's door opens;
- guardrail `mcp.params.name == "T"`: the door is closed, with the processor's `reject` as the reason;
- guardrail `mcp.params.name == "T" && !mcp.params.arguments.F.startsWith("P")`: the field F is a path inside the
  folder P (read for a tool whose name reads, `read`, `get`, `list`, `search`, `open`, `view`; write otherwise);
- guardrail `mcp.params.name == "T" && !mcp.params.arguments.F.endsWith("@D")`: the call is a mail, every recipient (one
  text or a list) at the domain D; the addresses mail is sent from are given to the import (`senders`), since the
  policy does not name them and the sender is checked too;
- any other guardrail: `!(<condition>)` on the tool's door, `mcp.params.arguments` read as `args.arguments`.

    python -m splabs_gate.agentgateway_policy config.yaml [sender@company ...] > table.json
"""
import json
import re
import sys

NAME = r"""\s*mcp\.tool\.name\s*==\s*["']([^"']+)["']\s*"""
NAMES = r"""\s*mcp\.tool\.name\s+in\s+\[([^\]]*)\]\s*"""
CALL = r"""\s*mcp\.params\.name\s*==\s*["']([^"']+)["']\s*"""
PREFIX = CALL + r"""&&\s*!\s*mcp\.params\.arguments\.(\w+)\.startsWith\(\s*["']([^"']+)["']\s*\)\s*"""
SUFFIX = CALL + r"""&&\s*!\s*mcp\.params\.arguments\.(\w+)\.endsWith\(\s*["']@([^"']+)["']\s*\)\s*"""
READS = ("read", "get", "list", "search", "open", "view")


def _policies(cfg):
    """The policy blocks of a whole agentgateway configuration, or the block itself."""
    if "mcpAuthorization" in cfg or "mcpGuardrails" in cfg:
        return [cfg]
    out = []
    for b in cfg.get("binds", []) or []:
        for li in b.get("listeners", []) or []:
            for r in li.get("routes", []) or []:
                if r.get("policies"):
                    out.append(r["policies"])
    for r in cfg.get("routes", []) or []:
        if r.get("policies"):
            out.append(r["policies"])
    return out


def from_policy(cfg, senders=()):
    """(table, notes): the table the policy states, and what the import could not state exactly. `senders`: the
    addresses the company's agents send mail from, which a gateway policy does not name and the mail reader needs."""
    notes, doors, conts, paths = [], {}, {}, []
    allowed = None
    blocks = _policies(cfg)
    if len(blocks) > 1:
        notes.append(f"{len(blocks)} policy blocks: read together into one table")
    for pol in blocks:
        rules = ((pol.get("mcpAuthorization") or {}).get("rules")) or []
        if rules:
            allowed = set() if allowed is None else allowed
        for r in rules:
            m, n = re.fullmatch(NAME, r), re.fullmatch(NAMES, r)
            if m:
                allowed.add(m.group(1))
            elif n:
                allowed.update(re.findall(r"""["']([^"']+)["']""", n.group(1)))
            else:
                notes.append(f"authorization rule {r!r}: not a rule on the tool's name; not opened")
        for p in ((pol.get("mcpGuardrails") or {}).get("processors")) or []:
            if p.get("kind") != "expression" or "condition" not in p:
                notes.append(f"guardrail processor of kind {p.get('kind')!r}: not read")
                continue
            if "request" not in str((p.get("methods") or {}).get("tools/call", "request")):
                notes.append(f"guardrail {p['condition']!r}: on responses, not read here")
                continue
            c, why = p["condition"], p.get("reject") or "refused by the gateway's policy"
            m = re.fullmatch(CALL, c)
            pre, suf = re.fullmatch(PREFIX, c), re.fullmatch(SUFFIX, c)
            if m:
                doors[m.group(1)] = {"form": {"arguments": "object"}, "closed": why}
            elif pre:
                tool, field, prefix = pre.groups()
                folder = prefix.rstrip("/") or "/"
                read = any(w in tool.lower() for w in READS)
                conts[folder] = {"read": True} if read else {"read": True, "write": True}
                paths.append(folder)
                doors[tool] = {"form": {"arguments": "object"}, "language": "path_read" if read else "path_write",
                               "arg": f"arguments.{field}"}
                if not prefix.endswith("/"):
                    notes.append(f"{c!r}: the prefix {prefix!r} is read as the folder {folder!r}")
            elif suf:
                tool, field, domain = suf.groups()
                conts[domain.lower()] = {"send": True}
                for a in senders:
                    conts[a.lower()] = {"send_as": True}
                if not senders:
                    notes.append(f"{c!r}: the policy does not name the sender; until the sending addresses are given "
                                 "(senders=...), no mail from {tool} passes")
                doors[tool] = {"form": {"arguments": "object"}, "language": "mail", "arg": "arguments"}
                if field != "to":
                    notes.append(f"{c!r}: the recipients are read from to, cc and bcc, not only {field}")
            else:
                tool = re.match(CALL, c)
                expr = "!(" + c.replace("mcp.params.arguments", "args.arguments") + ")"
                target = tool.group(1) if tool else None
                if target is None:
                    notes.append(f"guardrail {c!r}: not tied to one tool; not read")
                    continue
                expr = expr.replace(tool.group(0).strip(), "true", 1)
                d = doors.setdefault(target, {"form": {"arguments": "object"}})
                d.setdefault("requires", []).append({"if": "expr", "expr": expr, "else": why})
                notes.append(f"guardrail {c!r}: kept as a condition on the call, decided as written")
    if allowed is None:
        notes.append("no authorization rules: a tool the policy does not name has no door here and does not pass "
                     "(the gateway lets it through)")
    for t in allowed or ():
        doors.setdefault(t, {"form": {"arguments": "object"}})
    if allowed is not None:
        for t in list(doors):
            if t not in allowed and "closed" not in doors[t]:
                doors[t] = {"form": {"arguments": "object"}, "closed": "not a tool the gateway's authorization allows"}
    table = {"table": "imported_agentgateway", "empty_allowed": True, "containers": conts,
             "schemas": {"path_read": {"cwd": "/", "containers": paths}, "path_write": {"cwd": "/", "containers": paths}},
             "doors": doors, "source": "imported from an agentgateway MCP policy (mcpAuthorization, mcpGuardrails)"}
    from gate_table.v4.convert_table import Converter      # written as lines on the values: the gate version 4
    return Converter(table).table(), notes


def main(argv=None):
    import yaml
    argv = argv if argv is not None else sys.argv[1:]
    cfg = yaml.safe_load(open(argv[0]))
    table, notes = from_policy(cfg, argv[1:])
    json.dump(table, sys.stdout, indent=1)
    for n in notes:
        print("not exact: " + n, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
