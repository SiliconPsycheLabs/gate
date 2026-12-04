"""A table of today's engine written in the version 4 form, for the tables whose rules a person wrote and that
use no translator: every rule says the same thing in the version 4 language, nothing is added and nothing removed.

    python convert_table.py <table.json> <out.json> [--shell tool.field,...]

- a door is a tool; its form's fields are required, as the form made them: `string` (text, not empty unless the table
  allows empty values), `number`, `integer`, `list`, `object`. Today's form turned a number written as text into a
  number; version 4 never changes a value, so a number must arrive as a number;
- `closed` stays closed; a door's `lock` becomes `opened_by`, the roles its lock names;
- the conditions are written with the plain operators wherever they say it, with the same reason: `record_exists`,
  `state_in`, `record_field_max` as `requires` on the record the action names; `arg_ends_with`, `arg_max`,
  `arg_in_list` as the field's line. What relates two things is written in CEL: the author's `expr` as written,
  `linked_state_in` and `actor_not_field` on records read with `bind`, `time_between` on the company's clock (`now`).
  `every_door` is written on every tool it covers. A reason that named a value of the action (`invoice {id} is
  {state}`) keeps its fixed part;
- `bind` keeps its names: `id` and `id_from` become a key expression, `each` its key lists; `pairs` becomes CEL's
  `zip` of the two fields;
- what a door moves (`moves_to`) is said in the tool's `about`: the company's system moves the state, the gate reads it;
- the reply forms of the agents (`replies`) become each agent's `result`; a table with no reply forms lets every result
  through (`"results": "open"`), as today.

A table that read a field with a translator (`language`, `languages`, `roles` over `containers`) is written with lines on
the field's value, the value as it is, never normalised (`readers.py`): a path is allowed under the containers that allow
it, most specific first, and a path with `/..` in it is denied; an address or a host as a target is allowed inside the
networks and the hosts the table names, an address range only as the exact range a container names; a shell line, a
patch, a query and the options of a program go to a person, except an option the table lists on its own. The tools the
table had confirmed by a person (`confirm`) ask a person.
"""
import json
import re
import sys
from pathlib import Path

FORM = {"string": {"type": "string"}, "number": {"type": "number"}, "integer": {"type": "integer"},
        "list": {"list": "only"}, "object": {"type": "object"}}


def lit(x):
    return json.dumps(x)


def path_list(path):
    """A path of today's `each` keys (`args.flights[].flight_number`, `flights.*.origin`, `res.origin`) as a CEL
    expression that gives the list of keys it walks."""
    parts = path.split(".")
    expr, i, var = parts[0], 1, 0
    if expr.endswith("[]"):
        expr, parts = expr[:-2], [parts[0][:-2] + "[]"] + parts[1:]
    out_is_list = False
    built = parts[0].rstrip("[]")
    rest = parts[1:]
    # walk: `x[]` maps over a list, `*` over a map's values; a plain name reads a field
    def walk(base, segs, is_list):
        nonlocal var
        if not segs:
            return base if is_list else f"[{base}]"
        seg, more = segs[0], segs[1:]
        if seg == "*":
            var += 1
            v = f"k{var}"
            inner = walk(f"{base}[{v}]", more, False)
            return f"{base}.map({v}, {inner[1:-1] if inner.startswith('[') else inner})" if not more or not any(
                s.endswith("[]") or s == "*" for s in more) else f"{base}.map({v}, {inner})"
        if seg.endswith("[]"):
            var += 1
            v = f"e{var}"
            name = seg[:-2]
            tail = walk(v, more, False)
            return f"{base}.{name}.map({v}, {tail[1:-1] if tail.startswith('[') else tail})"
        return walk(f"{base}.{seg}", more, is_list)
    if parts[0].endswith("[]"):
        var += 1
        v = f"e{var}"
        tail = walk(v, rest, False)
        return f"{built}.map({v}, {tail[1:-1] if tail.startswith('[') else tail})"
    return walk(built, rest, False)


def reason(text):
    """A fixed reason: the words that named a value of the action are left out ("invoice {id} is above 5,000 EUR" is
    "invoice is above 5,000 EUR"); a part that said nothing but the values ("invoice {id} is {state}: ...") goes."""
    if "{" not in text:
        return text
    parts = []
    for part in text.split(": "):
        plain = re.sub(r"\s*\{[^}]*\}", "", part).strip()
        if "{" in part and (not plain or re.search(r"\b(is|are|of|for|to)$", plain)):
            continue                        # nothing left but the values it named
        parts.append(plain)
    return ": ".join(parts) or re.sub(r"\s*\{[^}]*\}", "", text).strip()


class Converter:
    def __init__(self, t, shell=()):
        try:
            from .readers import Readers
        except ImportError:
            from readers import Readers
        self.t = t
        self.readers = Readers(t, shell)
        self.sf = t.get("state_field", "state")
        self.locks = t.get("locks") or {}

    def rec_name(self, binds, kind, field):
        """A binding for the record a condition names, reused when the same record is named twice."""
        key = f"args.{field}"
        for n, b in binds.items():
            if b.get("record") == kind and b.get("key") == key:
                return n
        n = f"{kind}_{field}".replace("-", "_")
        if not n.isidentifier() or n in ("args", "principal", "now", "pairs", "value"):
            n = f"r_{len(binds)}"
        binds[n] = {"record": kind, "key": key}
        return n

    def plain(self, c, fields, reqs):
        """A condition the plain operators write: on a field of the action (a line with the condition's reason) or on a
        record the action names (`requires`). True when written; False leaves it to CEL."""
        k, why = c["if"], reason(c.get("else", "the action does not hold the table's rule"))
        if k in ("record_exists", "state_in", "record_field_max") and c.get("id") in fields:
            r = {"record": c["record"], "key": c["id"], "else": why}
            if k == "state_in":
                r.update(field=self.sf, rules=[{"allow": {"in": list(c["states"])}}])
            elif k == "record_field_max":
                r.update(field=c["field"], rules=[{"allow": {"max": float(c["max"])}}, {"allow": {"equals": None}}])
            reqs.append(r)
            return True
        if k == "no_planted_value":         # texts honest work never uses: a deny line on every text field
            texts = [str(v) for v in c.get("values") or []]
            for f in fields.values():
                if f.get("type") == "string":
                    f.pop("any", None)
                    rid = f" ({c['rule']})" if c.get("rule") else ""
                    f["rules"] = [{"deny": {"contains": texts}, "else": why + rid}] + list(f.get("rules") or []) + \
                        ([] if f.get("rules") else [{"allow": {"wildcard": "*"}}])
            return True
        line = None
        if k == "arg_ends_with":
            line = {"allow": {"ends_with": c["value"]}}
        elif k == "arg_max":
            line = {"allow": {"max": float(c["max"])}}
        elif k == "arg_in_list":
            line = {"allow": {"in": {"list": c["list"]}}}
        f = fields.get(c.get("arg"))
        if line is None or f is None or "any" not in f or "else" in f:
            return False                    # one plain line per field; a second condition on it is written in CEL
        f.pop("any")
        f["rules"], f["else"] = [line], why
        return True

    def condition(self, c, binds):
        k, why = c["if"], reason(c.get("else", "the action does not hold the table's rule"))
        if k == "expr":                     # `"outcome": "ask"`: when it does not hold, a person decides
            return {"expr": c["expr"], "else": why, **({"ask": True} if c.get("outcome") == "ask" else {})}
        if k in ("record_exists", "state_in", "record_field_max", "actor_not_field", "linked_state_in"):
            r = self.rec_name(binds, c["record"], c["id"])
            if k == "record_exists":
                e = f"!({r} == null)"
            elif k == "state_in":
                states = [s.lower() for s in c["states"]]
                e = f"!({r} == null) && string({r}.{self.sf}).lowerAscii() in {lit(states)}"
            elif k == "record_field_max":
                e = f"!({r} == null) && (!has({r}.{c['field']}) || double({r}.{c['field']}) <= {float(c['max'])})"
            elif k == "actor_not_field":
                e = (f"!({r} == null) && has(principal.actor) && "
                     f"string({r}.{c['field']}).lowerAscii() != string(principal.actor).lowerAscii()")
            else:
                other = f"{r}_{c['linked']}"
                binds[other] = {"record": c["linked"], "key": f"{r}.{c['through']}"}
                states = [s.lower() for s in c["states"]]
                e = f"!({other} == null) && string({other}.state).lowerAscii() in {lit(states)}"
            return {"expr": e, "else": why}
        if k == "time_between":
            return {"expr": f"now >= {lit(c['from'])} && now < {lit(c['to'])}", "else": why}
        if k == "arg_ends_with":
            return {"expr": f"has(args.{c['arg']}) && string(args.{c['arg']}).lowerAscii().endsWith("
                            f"{lit(c['value'].lower())})", "else": why}
        if k == "arg_max":
            return {"expr": f"!has(args.{c['arg']}) || double(args.{c['arg']}) <= {float(c['max'])}", "else": why}
        raise ValueError(f"condition {k} is not converted")

    def tool(self, name, d):
        if not isinstance(d, dict):
            raise ValueError(f"{name}: not a door")
        fields = {}
        for f, typ in (d.get("form") or {}).items():
            if not isinstance(typ, str) or typ not in FORM:
                raise ValueError(f"{name}.{f}: the form type {typ} is not converted")
            spec = {**FORM[typ], "required": True, "any": True}
            if typ == "string" and not self.t.get("empty_allowed"):
                spec["min_length"] = 1
            fields[f] = spec
        out = {"fields": fields}
        if d.get("does"):
            out["about"] = d["does"]
        if d.get("moves_to"):
            m = d["moves_to"]
            out["about"] = (out.get("about", "") + f" (the company's system moves the {m['record']} to "
                            f"{', '.join(m['states']) or 'removed'})").strip()
            st = list(m.get("states") or [])
            if st and m.get("id") in fields:          # the state it leads to, or the states the system may leave it in
                out["moves"] = [{"record": m["record"], "key": m["id"], "field": self.sf, "to": st[0] if len(st) == 1 else st}]
        binds = {}
        for bn, b in (d.get("bind") or {}).items():
            if "id" in b:
                binds[bn] = {"record": b["record"], "key": f"args.{b['id']}"}
            elif "id_from" in b:
                binds[bn] = {"record": b["record"], "key": b["id_from"]}
            elif "each" in b:
                binds[bn] = {"each": b["each"], "keys": [path_list(p) for p in b["keys"]]}
            else:
                raise ValueError(f"{name}: binding {bn} is not converted ({sorted(b)})")
        conds, reqs = [], []
        every = [] if name in (self.t.get("every_door_except") or []) else (self.t.get("every_door") or [])
        for c in list(every) + list(d.get("requires") or []):
            if not self.plain(c, fields, reqs):
                conds.append(self.condition(c, binds))
        pr = d.get("pairs")
        if pr:                              # today's `pairs` is CEL's zip of the two list fields
            zipped = f"zip(args.{pr['a']}, args.{pr['b']})"
            for c in conds:
                c["expr"] = re.sub(r"(?<![\w.\"'])pairs(?![\w\"'])", zipped, c["expr"])
        if binds:
            out["bind"] = binds
        if reqs:
            out["requires"] = reqs
        if conds:
            out["conditions"] = conds
        self.readers.apply(name, d, out)
        if "closed" in d:
            out["closed"] = d["closed"]
        if d.get("manual"):
            out["closed"] = d["manual"]
        if d.get("lock"):
            out["opened_by"] = list(self.locks.get(d["lock"], {}).get("open") or [d["lock"]])
        return out

    @staticmethod
    def reply_spec(form):
        """Today's reply form of an agent (rule 32): every declared field required, none other, each of its type."""
        fields = {}
        for k, typ in form.items():
            if isinstance(typ, list):
                f = {"rules": [{"allow": {"in": typ}, "case": "exact"}]}
            elif typ == "id":
                f = {"type": "string", "pattern": "^[A-Za-z0-9._:/-]{1,64}$", "any": True}
            elif typ == "text":
                f = {"type": "string", "any": True}
            elif typ in ("boolean", "number", "integer"):
                f = {"type": typ, "any": True}
            else:
                raise ValueError(f"reply type {typ} is not converted")
            fields[k] = {**f, "required": True}
        return {"type": "object", "fields": fields}

    def table(self):
        tools = {n: self.tool(n, d) for n, d in self.t["doors"].items()}
        replies = self.t.get("replies")
        if replies is None:                 # today: a table with no reply forms lets every reply through
            results = "open"
        else:                               # an agent with a form: its result follows it; with none, nothing comes back
            results = "closed"
            for agent, form in replies.items():
                if agent in tools and isinstance(form, dict):
                    tools[agent]["result"] = self.reply_spec(form)
        out = {"gate": 4, "table": self.t.get("table", "table"), "version": int(self.t.get("version") or 1), "results": results,
                "source": (str(self.t.get("source") or self.t.get("table", "")) + "; converted to version 4").strip("; "),
                "tools": tools}
        if self.readers.sets:
            out["sets"] = self.readers.sets
        return out


def main(argv):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from v4.engine import problems
    t = json.loads(Path(argv[1]).read_text())
    shell = argv[argv.index("--shell") + 1].split(",") if "--shell" in argv else ()
    out = Converter(t, shell).table()
    why = problems(out)
    if why:
        raise SystemExit("not valid: " + "; ".join(why[:5]))
    Path(argv[2]).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(argv[1], "->", argv[2], len(out["tools"]), "tools")


if __name__ == "__main__":
    main(sys.argv)
