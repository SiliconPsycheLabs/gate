"""Is this document a table the engine can read? (the format: docs/FORMAT.md)

    problems(table) -> list of sentences, empty when the table can be read
    loads_table(text) -> the table, read from its JSON text; a key written twice in one object raises ValueError
    load_table(path)  -> the same, from a file
    duplicate_keys(text) -> where a key is written twice in one object, empty when none is

A table is read from its text with `loads_table`, never with a bare `json.loads`: JSON lets an object name the same
key twice and Python keeps the last one silently, so a container written twice (the second time with `write`) would
open what the first entry closes, and nobody reading the file would see it.

Only the form is checked: the keys, the kinds of condition and what each needs, the names a condition refers to.
Whether a rule is the right one is answered by trying it on the log, never here.
"""

import json

TYPES = ("string", "number", "integer", "list", "object")

# what each kind of condition needs besides `if` and `else`
KINDS = {
    "record_exists": ("record", "id"),
    "state_in": ("record", "id", "states"),
    "linked_state_in": ("record", "id", "linked", "through", "states"),
    "record_field_max": ("record", "id", "field", "max"),
    "arg_max": ("arg", "max"),
    "arg_in_list": ("arg", "list"),
    "arg_ends_with": ("arg", "value"),
    "time_between": ("from", "to"),
    "actor_not_field": ("record", "id", "field"),
    "address_allowed": ("address", "port"),
    "no_planted_value": ("values",),
    "expr": ("expr",),
    "schema": ("schema",),              # 2.18.0: a document's body schema, checked natively
    "filter": ("field", "as", "rules"),  # 3.1.0: a firewall list on a field, first match decides
}



RESERVED_NAMES = {"args", "session", "principal", "pairs"}     # names an expression reads, never a bound record's


class _Pairs(list):
    """The pairs of one JSON object, kept as written until the whole document is read, so a duplicate is named with its
    full place (`containers./repo/deploy.sh`), not only its key."""


def _keep_pairs(pairs):
    return _Pairs(pairs)


def _resolve(v, where, out):
    if isinstance(v, _Pairs):
        d, seen = {}, set()
        for k, x in v:
            at = f"{where}.{k}" if where else k
            if k in seen:
                out.append(at)
            seen.add(k)
            d[k] = _resolve(x, at, out)
        return d
    if isinstance(v, list):
        return [_resolve(x, f"{where}[{i}]", out) for i, x in enumerate(v)]
    return v


def duplicate_keys(text):
    """Where a key is written twice in one object of this JSON text, as paths (`doors.Edit.form.path`); [] when none."""
    out = []
    _resolve(json.loads(text, object_pairs_hook=_keep_pairs), "", out)
    return out


def loads_table(text):
    """The table read from its JSON text. A key written twice in one object raises ValueError, naming each place."""
    out = []
    doc = _resolve(json.loads(text, object_pairs_hook=_keep_pairs), "", out)
    if out:
        raise ValueError("a key is written twice in the table, and only one of the two would count: " + ", ".join(out))
    return doc


def load_table(path):
    with open(path, encoding="utf-8") as f:
        return loads_table(f.read())


def _principal_keys(v, where, out):
    """`principal` (2.13.0): the keys a call's principal must carry, a list of texts."""
    if not isinstance(v, list) or not v or not all(isinstance(k, str) and k.strip() for k in v):
        out.append(f"{where}: \"principal\" lists the keys a call's principal must carry (tenant, credential, actor)")


def _condition(c, where, door, table, out):
    if not isinstance(c, dict) or c.get("if") not in KINDS:
        out.append(f"{where}: a condition needs \"if\", one of {', '.join(KINDS)}")
        return
    if not isinstance(c.get("else"), str) or not c["else"].strip():
        out.append(f"{where}: a condition needs \"else\", the reason given to the agent when it fails")
    for k in KINDS[c["if"]]:
        if k not in c:
            out.append(f"{where}: {c['if']} needs \"{k}\"")
        elif isinstance(c[k], str) and not c[k].strip():
            out.append(f"{where}: \"{k}\" is empty")
    form = (door or {}).get("form", {})
    for k in ("arg", "id", "address", "port"):
        if door is not None and isinstance(c.get(k), str) and c[k] not in form:
            out.append(f"{where}: \"{c[k]}\" is not a field of the function's form")
    if c["if"] in ("state_in", "linked_state_in") and not (isinstance(c.get("states"), list) and c.get("states")):
        out.append(f"{where}: \"states\" is a list with at least one state")
    if c["if"] in ("arg_max", "record_field_max") and not isinstance(c.get("max"), (int, float)):
        out.append(f"{where}: \"max\" is a number")
    if c["if"] == "filter":
        from .engine import FILTER_AS
        if not (isinstance(c.get("field"), str) and c["field"].strip()):
            out.append(f"{where}: \"field\" is the path of the field the list reads (`to`, `arguments.to[]`, `_target`)")
        if c.get("as") not in FILTER_AS:
            out.append(f"{where}: \"as\" is one of {', '.join(FILTER_AS)}")
        lines = c.get("rules")
        if not (isinstance(lines, list) and lines and all(
                isinstance(x, dict) and len(x) == 1 and next(iter(x)) in ("allow", "deny")
                and isinstance(next(iter(x.values())), str) and next(iter(x.values())).strip() for x in lines)):
            out.append(f"{where}: \"rules\" is a list of lines, each {{\"allow\": \"<pattern>\"}} or {{\"deny\": \"<pattern>\"}}")
        elif c.get("as") == "email" and any("@" not in next(iter(x.values())) for x in lines):
            out.append(f"{where}: an email pattern has a local part and a host (`*@*.example.com`)")
    if "decoy" in c and not (isinstance(c["decoy"], str) and c["decoy"].strip()):
        out.append(f"{where}: \"decoy\" is the text the agent reads instead of the reason, and it is not empty")
    if c["if"] == "no_planted_value" and "values" in c:
        v = c["values"]
        if not (isinstance(v, list) and v and all(isinstance(x, str) and len(x) >= 8 for x in v)):
            out.append(f"{where}: \"values\" is a list of planted values, each a text of at least 8 characters")
    if c["if"] == "schema" and not (isinstance(c.get("schema"), dict) and c.get("read", "json") in ("json", "form")
                                    and isinstance(c.get("closed", False), bool)):
        out.append(f"{where}: \"schema\" is the body's schema (an object), \"read\" is json or form, \"closed\" true or false")
    if c["if"] == "expr" and isinstance(c.get("expr"), str):
        why = _read(c["expr"])
        if why:
            out.append(f"{where}: the expression is not read: {why}")


_READ = {}          # expression text -> "" when it is read, else the first line of the error
_READ_MAX = 20000


def _read(expr):
    """Whether the expression language reads `expr`. A table compiled from a vendor's document repeats the same
    expression on many doors (Cloudflare: 30,646 written, 3,778 distinct), so each text is read once."""
    if expr not in _READ:
        try:
            import celpy
            celpy.Environment().compile(expr)
            why = ""
        except Exception as e:  # noqa: BLE001
            why = str(e).splitlines()[0][:160]
        if len(_READ) >= _READ_MAX:
            _READ.clear()
        _READ[expr] = why
    return _READ[expr]


def problems(table):
    out = []
    if not isinstance(table, dict) or not isinstance(table.get("doors"), dict) or not table["doors"]:
        return ["a table needs \"doors\": the functions and language doors the agent may use"]
    for i, c in enumerate(table.get("every_door", []) or []):
        _condition(c, f"every door, condition {i + 1}", None, table, out)
    # 3.3.0: letter case is one rule of the engine, "fold" (lower case, the default) or "exact"; anything else would
    # silently fold, so the table is refused
    cs = table.get("containers", {})
    places = [("the table", table)] + [(f"container {k}", c) for k, c in (cs.items() if isinstance(cs, dict) else [])]
    for name, d in table["doors"].items():
        if isinstance(d, dict):
            places += [(f"{name}, condition {i + 1}", c) for i, c in enumerate(d.get("requires") or [])]
    places += [(f"every door, condition {i + 1}", c) for i, c in enumerate(table.get("every_door") or [])]
    for where, d in places:
        if isinstance(d, dict) and "case" in d and d["case"] not in ("fold", "exact"):
            out.append(f"{where}: \"case\" is \"fold\" (names and texts compared in lower case) or \"exact\"")
    for key, c in (cs.items() if isinstance(cs, dict) else enumerate(cs if isinstance(cs, list) else [])):
        if isinstance(c, dict) and "decoy" in c and not (isinstance(c["decoy"], str) and c["decoy"].strip()):
            out.append(f"container {key}: \"decoy\" is the text the agent reads instead of the reason, and it is not empty")
    for name, d in table["doors"].items():
        if not isinstance(d, dict):
            out.append(f"{name}: a door is an object")
            continue
        form = d.get("form", {})
        if not isinstance(form, dict) or any(t not in TYPES for t in form.values()):
            out.append(f"{name}: \"form\" gives each field one of {', '.join(TYPES)}")
        if "decoy" in d and not ("closed" in d and isinstance(d["decoy"], str) and d["decoy"].strip()):
            out.append(f"{name}: a door's \"decoy\" answers its \"closed\": a closed door and a text that is not empty")
        ways = [k for k in ("requires", "closed", "language") if k in d]
        if ways == ["requires", "language"]:       # 3.3.0: a language door may carry conditions, read around its text
            ways = ["language"]
        if len(ways) > 1:
            out.append(f"{name}: a door has one of \"requires\", \"closed\", \"language\", not {' and '.join(ways)}")
        if "closed" in d and (not isinstance(d["closed"], str) or not d["closed"].strip()):
            out.append(f"{name}: \"closed\" is the reason given to the agent")
        if "manual" in d and ("closed" in d or not isinstance(d["manual"], str) or not d["manual"].strip()):
            out.append(f"{name}: \"manual\" is the reason given to the agent while a person does the action, and a closed door is not also manual")
        if "language" in d and d.get("arg") != "*" and d.get("arg") not in form:
            out.append(f"{name}: a language door names in \"arg\" the field that holds the text")
        if not isinstance(d.get("requires", []), list):
            out.append(f"{name}: \"requires\" is a list of conditions")
            continue
        for i, c in enumerate(d.get("requires", [])):
            _condition(c, f"{name}, condition {i + 1}", d, table, out)
        if "principal" in d:
            _principal_keys(d["principal"], name, out)
        if "effect" in d and d["effect"] not in ("read", "write", "signin"):
            out.append(f"{name}: \"effect\" is read, write or signin: the access the task must grant on the host the door reaches")
        if "delegates" in d:
            h = d["delegates"]
            if not (isinstance(h, dict) and set(h) in ({"agent", "task"}, {"agent"}) and all(isinstance(v, str) and v for v in h.values())):
                out.append(f"{name}: \"delegates\" names the field that holds the agent and, when the call states the "
                           "task it hands on, the field that holds it: {\"agent\": \"<field>\", \"task\": \"<field>\"}")
            if table.get("task") is not True:
                out.append(f"{name}: a door that hands work on is decided under the task contract: the table needs \"task\": true")
        if isinstance(d.get("bind"), dict) and set(d["bind"]) & RESERVED_NAMES:
            out.append(f"{name}: a bound name is not one of {', '.join(sorted(RESERVED_NAMES))}: an expression reads those already")
        if isinstance(d.get("bind"), dict) and d["bind"]:
            from .engine import bind_order
            try:
                bind_order(d["bind"])                  # read by what each name needs, never by the order of the keys
            except ValueError as e:
                out.append(f"{name}: {e}")
    if "principal" in table:
        _principal_keys(table["principal"], "principal", out)
    if "replies" in table:                              # the reply gate (2.17.0)
        from .engine import REPLY_TYPES
        r = table["replies"]
        if not isinstance(r, dict):
            out.append("replies: an object of agents, each with the fields of its reply")
        else:
            for agent, f in r.items():
                if not isinstance(f, dict) or not f:
                    out.append(f"replies, {agent}: the fields of its reply, at least one")
                    continue
                for k, typ in f.items():
                    ok = typ in REPLY_TYPES or (isinstance(typ, list) and typ and all(
                        isinstance(x, (str, int, float, bool)) for x in typ))
                    if not ok:
                        out.append(f"replies, {agent}, {k}: a type is one of {', '.join(REPLY_TYPES)} or a list of the values allowed")
    if "task" in table and table["task"] is not True:
        out.append("task: true, or no key: the task contract is on for the whole table or not at all")
    for block in ("counters", "switches"):              # the gate keeps no memory of a session
        if table.get(block):
            out.append(f"{block}: the gate keeps no {block[:-1] if block == 'counters' else 'switch'}. A count or a state a rule reads is a field of "
                       "the company's object, read with a condition on that record")
    given = table.get("given_states", {})
    if not isinstance(given, dict) or any(not isinstance(v, list) or not all(isinstance(x, str) for x in v) for v in given.values()):
        out.append("given_states: for each kind of record, the list of states the company itself sets")
    else:
        out.extend(_circles(table))
    containers = table.get("containers")
    for name, c in (containers.items() if isinstance(containers, dict) else []):
        gone = sorted(k for k in c if k.endswith("_session")) if isinstance(c, dict) else []
        if gone:
            out.append(f"container {name}: {', '.join(gone)}: nothing is summed over a session; a limit is stated per statement (`_max`)")
    return out


def _needs(table, d):
    """The states a door needs before it can pass: (kind of record, states), from its state conditions and from the
    conditions every door carries."""
    out = []
    for c in list(table.get("every_door", []) or []) + list(d.get("requires", []) or []):
        if not isinstance(c, dict) or not isinstance(c.get("states"), list):
            continue
        if c.get("if") == "state_in" and c.get("record"):
            out.append((str(c["record"]), tuple(c["states"])))
        elif c.get("if") == "linked_state_in" and c.get("linked"):
            out.append((str(c["linked"]), tuple(c["states"])))
    return out


def never_pass(table):
    """Doors that can never pass because they wait for each other: each needs a state of a record that only another
    door of the same circle brings about (pay an invoice only when its order is shipped, ship the order only when its
    invoice is paid). A needed state is there to start with when no door moves records of its kind, when no door
    brings a record to it (the company sets it), or when the table names it in "given_states"; otherwise it is there
    once a door that can pass brings a record to it. A closed or manual door opens only by a person and is left out."""
    doors = {n: d for n, d in table.get("doors", {}).items() if isinstance(d, dict) and "closed" not in d and not d.get("manual")}
    made = {}                                            # (kind, state) -> the doors that bring a record to it
    for n, d in doors.items():
        m = d.get("moves_to")
        if isinstance(m, dict) and m.get("record"):
            for st in m.get("states") or []:
                made.setdefault((str(m["record"]), st), []).append(n)
    moved = {k for k, _ in made}
    given = {(str(k), s) for k, v in (table.get("given_states") or {}).items() for s in v}

    def there(kind, states, live):
        if kind not in moved:
            return True
        return any((kind, s) in given or (kind, s) not in made or any(p in live for p in made[(kind, s)]) for s in states)
    needs = {n: [(k, ss) for k, ss in _needs(table, d) if k in moved] for n, d in doors.items()}   # read once
    live = {n for n, ns in needs.items() if not ns}
    waiting, grew = [n for n, ns in needs.items() if ns], True
    while grew and waiting:
        grew, still = False, []
        for n in waiting:
            if all(there(k, ss, live) for k, ss in needs[n]):
                live.add(n)
                grew = True
            else:
                still.append(n)
        waiting = still
    return {n: [(k, ss, sorted({p for s in ss for p in made.get((k, s), [])})) for k, ss in needs[n] if not there(k, ss, live)]
            for n in waiting}


def _circles(table):
    stuck = never_pass(table)
    out = []
    for n, waits in sorted(stuck.items()):
        why = "; ".join(f"{k} in {' or '.join(ss)}, which only {', '.join(by)} brings about" for k, ss, by in waits)
        out.append(f"{n}: it can never pass, it waits in a circle: it needs {why}. Break the circle, or name in "
                   "\"given_states\" the state the company itself sets")
    return out
