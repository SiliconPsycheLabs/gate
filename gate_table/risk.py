"""What a table leaves open, read from the table alone, with a level set by a fixed rule.

    reading(table, read_only=()) -> {"level": "low" | "medium" | "high", "why": [sentences], "tools": {name: {...}}}
    read_only_of(tool_definitions) -> the names an MCP tool list marks `readOnlyHint: true`
    text(r)        -> the reading for a person, a few lines
    python -m gate_table.risk <table.json> [--read-only=tool,tool] [--json]

The idea comes from Kopai's risk tiers ("assigned, not chosen", worked out "from how it's set up", read 2026-12-11);
here it serves the gate rule of 2026-12-07: a table that leaves a command, a body, an address or a code field open to
every value says so beside its result. It reads the table and nothing else: no model, no log, no disk, no network, so
the same table always gives the same reading. Like `v4/widen.py` it never takes part in a decision: the engine does not
import it, and a table at any level is decided exactly as before.

For each tool:
- `state`: `closed` (every action refused), `person` (every action goes to a person) or `passes`;
- `open`: the fields that let every value through: `"any": true` with no check that bounds the value (a pattern, a
  format, a number range, an official message, a type of true/false/null), including `other_keys` (`<field>.*`,
  every key not listed), unless the field is the key of a record the tool `requires` (then only the company's records
  pass);
- `wide`: the `allow` lines that let through more than their operand (`starts_with`, `ends_with`, `contains`,
  `wildcard`), as `field: operator operand`;
- `expr`: the fields with an `allow` line written in CEL, which this reading does not judge;
- `records`: the fields bound to the company's records (`requires`); `conditions`: how many CEL conditions the tool has;
- `way_back`: `declared` (an `undo` tool), `none` (`undo: {"none": ...}`) or `not declared`;
- `reads_only`: the caller named the tool as one that only reads (`read_only`, from the tool's own definition: the
  MCP annotation `readOnlyHint`), or the table says so with `"effect": "read"` (4.16.0). A table that says neither leaves open whether a tool reads or changes something, so a tool
  nobody named is taken as one that may change something.

The level, by a fixed rule:
- **high**: a tool that may change something passes without a person, has a field open to every value, no way back
  is declared for it, and no CEL condition of the tool could narrow it;
- **medium**: not high, and a tool that passes without a person has an open field (it only reads, a way back is
  declared, or CEL conditions this reading does not read may narrow it) or a wide `allow` line;
- **low**: every tool that passes without a person bounds every field by equality, a range, a check or a record.
What a CEL condition narrows is not read here: a tool whose open fields only conditions may narrow is said so, at the
medium level, with the number of its conditions, so a person reads them.
"""
import json
import sys

BOUNDS = ("pattern", "format", "message", "sepa", "minimum", "maximum", "exclusive_minimum", "exclusive_maximum",
          "multiple_of", "as_integer", "as_number")
SMALL_TYPES = {"boolean", "null"}
WIDE = ("starts_with", "ends_with", "contains", "wildcard")
WORDS = ("allow", "deny", "ask")


def _bounded(spec):
    types = spec.get("type")
    types = set(types if isinstance(types, list) else [types]) if types else set()
    return bool(types) and types <= SMALL_TYPES or any(k in spec for k in BOUNDS)


def _operand(v):
    if isinstance(v, dict):
        return "{" + ", ".join(f"{k}: {x}" for k, x in v.items()) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(_operand(x) for x in v[:3]) + (", ..." if len(v) > 3 else "") + "]"
    return json.dumps(v, ensure_ascii=False)


def _walk(spec, path, out):
    """Every field under `spec`, named by its path (`arguments.path`, `arguments.*` for the keys not listed)."""
    if not isinstance(spec, dict):
        return
    if "fields" in spec or "other_keys" in spec:
        for k, v in (spec.get("fields") or {}).items():
            _walk(v, f"{path}.{k}" if path else k, out)
        if "other_keys" in spec:
            _walk(spec["other_keys"], f"{path}.*" if path else "*", out)
        return
    if "one_of" in spec:
        for i, v in enumerate(spec["one_of"]):
            _walk(v, f"{path}[{i}]", out)
        return
    if spec.get("any"):
        if not _bounded(spec):
            out["open"].append(path)
        return
    for line in spec.get("rules") or []:
        word = next((w for w in WORDS if w in line), None)
        if word != "allow" or not isinstance(line[word], dict):
            continue
        (op, val), = line[word].items()
        if op in WIDE:
            out["wide"].append(f"{path}: {op} {_operand(val)}")
        elif op == "expr":
            out["expr"].append(path)


def read_only_of(tool_definitions):
    return {t["name"] for t in tool_definitions or [] if (t.get("annotations") or {}).get("readOnlyHint") is True}


def _tool(tool):
    t = {"state": "closed" if "closed" in tool else "person" if "ask" in tool else "passes",
         "open": [], "wide": [], "expr": [],
         "records": sorted({r["key"] for r in tool.get("requires") or [] if isinstance(r, dict) and "key" in r}),
         "conditions": len(tool.get("conditions") or [])}
    for name, spec in (tool.get("fields") or {}).items():
        _walk(spec, name, t)
    t["open"] = [p for p in t["open"] if p not in t["records"]]
    undo = tool.get("undo")
    t["way_back"] = "not declared" if not undo else "none" if "none" in undo else "declared"
    return t


def reading(table, read_only=()):
    tools = {name: {**_tool(spec), "reads_only": name in set(read_only) or (isinstance(spec, dict) and spec.get("effect") == "read")}
             for name, spec in (table.get("tools") or {}).items()}
    high, medium = [], []
    for name, t in tools.items():
        if t["state"] != "passes":
            continue
        if t["open"] and t["way_back"] != "declared" and not t["reads_only"] and not t["conditions"]:
            high.append(f"{name}: {', '.join(t['open'])} let every value through, and no way back is declared")
        elif t["open"]:
            since = ("the tool only reads" if t["reads_only"] else "a way back is declared" if t["way_back"] == "declared"
                     else f"only its {t['conditions']} CEL condition(s), not read here, may narrow them")
            medium.append(f"{name}: {', '.join(t['open'])} let every value through ({since})")
        elif t["wide"]:
            medium.append(f"{name}: {len(t['wide'])} allow line(s) let through more than their operand")
    level = "high" if high else "medium" if medium else "low"
    why = high + medium if (high or medium) else ["every tool that passes without a person bounds every field"]
    return {"level": level, "why": why, "tools": tools,
            "every_value_lines": len(table.get("every_value") or []), "results": table.get("results", "closed")}


def text(r):
    L = [f"Level: {r['level']}"] + [f"- {w}" for w in r["why"]]
    for name, t in r["tools"].items():
        bits = [t["state"] + (", only reads" if t["reads_only"] else "")]
        if t["records"]:
            bits.append("bound to records: " + ", ".join(t["records"]))
        if t["conditions"]:
            bits.append(f"{t['conditions']} CEL condition(s), not read here")
        if t["expr"]:
            bits.append("CEL lines on: " + ", ".join(t["expr"]))
        if t["wide"]:
            bits.append("wide lines: " + "; ".join(t["wide"][:4]) + (" ..." if len(t["wide"]) > 4 else ""))
        bits.append("way back " + t["way_back"])
        L.append(f"  {name}: " + "; ".join(bits))
    if r["results"] == "open":
        L.append("  results: open (what a tool returns is not checked)")
    return "\n".join(L)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    from gate_table.validate import load_table
    ro = next((a.split("=", 1)[1].split(",") for a in argv if a.startswith("--read-only=")), ())
    r = reading(load_table(argv[0]), ro)
    print(json.dumps(r, indent=1, ensure_ascii=False) if "--json" in argv else text(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
