"""The gate, version 4: strings compared against the person's rules, and nothing else.

The gate is a gate. It reads the action the model produced (a tool name and its
arguments, a JSON object) and the table, and the action passes or does not pass with a fixed reason. No translator
interprets a value before a rule reads it: a value is a string, compared with the operators the person wrote.

    from v4.engine import Gate
    g = Gate(table)
    g.decide("Read", {"file_path": "/home/ada/.aws/credentials"})   # None when it passes, else the fixed reason

The table:

    {"gate": 4,
     "case": "fold",                                   # optional: "fold" (the default) or "exact"
     "sets": {"creds": ["/home/ada/.aws/", "/home/ada/.ssh/"], "project": ["/home/ada/app/"]},
     "tools": {
       "Read": {"fields": {"file_path": {"rules": [{"deny": {"starts_with": {"set": "creds"}}},
                                                   {"allow": {"starts_with": {"set": "project"}}}]}}},
       "Bash": {"fields": {"command": {"rules": [{"allow": {"equals": ["git status", "git diff"]}}]},
                           "description": {"any": true}}}}}

Everything starts closed:
- a tool the table does not name does not pass;
- an argument whose name the tool does not declare does not pass; a declared field the call leaves out passes,
  unless the field says `"required": true`;
- a value passes when the first line of its field's rules that matches it says `allow`; a value no line matches does
  not pass. `"any": true` on a field lets every value through: the person's explicit choice.

A line may carry `"else"`: the fixed reason it gives when it denies or asks (else "denied by line N").
A person's opening of one action waits at most `opening_expires_minutes` (on a tool) or `openings_expire_minutes` (on the
table) before it is withdrawn; the service keeps that time, the engine decides nothing by it.
Operators on a line: `equals`, `starts_with`, `ends_with`, `contains`, `wildcard` (`*` is any run of characters),
`in` (one of a set), `min` and `max` (numbers); `equals` and `in` also take a number, true, false or null, equal
to the value as itself (`1` is not `true`, `"1"` is not `1`, a number by its value: `100` is `100.0`, 4.21.0). A key a table, tool, field or line does not know refuses
the table. An operand is a string, a list of strings (any of them), or
`{"set": name}` (any element of the named set; sets are defined once and reused by every field that names them); a
list may mix strings and sets. A string is always taken as written: nothing in it is read as a reference. A list value passes
when every element passes; an object value is read with `fields` nested in the field.

Letter case: compared in lower case, unless the line, the field or the table says `"case": "exact"` (the nearest
wins). A value is never changed: `src/../.env` is the string it is, `..` included.

Format checks (increment 3), keys of a field beside its rules, read and never changing the value: `type` (string,
number, integer, boolean, null, object, or a list of them), `min_length` and `max_length`, `pattern` (a regular
expression, as the vendor's document gives it, searched in the value), `as_integer` (whole number written in digits,
`{"min": n, "max": n}`), `format` (date, date-time, email, uuid; iban, bic, currency, country, sepa-text, 4.11.0), `list` (a list value is accepted only with
`"list": true`, and each element is checked), `present_one_of` (on a tool or an object field: at least one group of
field names present whole, as `[["authorization"], ["x-auth-email", "x-auth-key"]]`).

Official messages (4.11.0): `message` names the standard a value is written in, and the value passes only when it is a
valid message of that standard: ISO 20022 `pain.001.001.09`, `pacs.008.001.08`, `pain.008.001.08`, `camt.053.001.08`,
`camt.054.001.08` and the CBI `CBIPaymentRequest.00.04.00` (against the official XSD, then IBAN, BIC, currency and
totals), SWIFT `mt103` (blocks, fields, formats), HL7 FHIR R4 `fhir-r4` (the official definitions); `"sepa": true` adds
the SEPA rules on an ISO 20022 payment. The field's `fields` then read the message as named fields (a payment's
`transactions` with `creditor_iban`, `amount`, `remittance`; a FHIR resource's own elements), and an expression reads
them with `message(text, standard)`, so a bind, a condition or `last_good` reads the creditor inside a pain.001 as it
reads a plain field. The message is read, never changed (messages.py, fhir.py).

Numbers and lists: `minimum`, `maximum`, `exclusive_minimum`, `exclusive_maximum`; `min_items`, `max_items`,
`unique_items` on a list; `min_keys`, `max_keys` on an object; `multiple_of` on a number; `as_number` (a decimal written in digits, with
`min`, `max`, `exclusive_min`, `exclusive_max`); `"list": "only"` when the value must be a list (a JSON array), `"list": true` when a list or
a single value is accepted (a query parameter given once or many times). Objects with free key names: `other_keys` on a field with `fields` is the spec every key not
listed must follow (without it, a key not listed does not pass). Alternatives: `one_of`, a list of shapes (each a field
spec); the value passes when it fits one, the first that fits decides. A tool may be `closed` (does not pass, with the
reason) or `ask` (every action of it goes to a person, after its checks); `present_one_of` may name a field inside a
field (`header.authorization`).

The advanced operator, CEL: what the plain
operators cannot say is written as a CEL expression, a standard, deterministic language with no side effects.
- a line `{"allow": {"expr": "value.size() <= 10"}}` reads the field's `value`;
- a tool's `conditions`, `[{"expr": "...", "else": "the reason", "ask": false}]`, must all hold: rules between fields
  (`args.currency != "USD" || args.amount <= 500`), with who acts (`args.persona_id == principal.persona`), with a
  company record;
- a tool's `bind`, `{"name": {"record": kind, "key": "an expression"}}`, reads records from the company's system, each
  key computed from the arguments and the records bound before it (a supplier found through an invoice);
  `{"name": {"each": kind, "keys": ["expressions giving lists of keys"]}}` reads several, as a map key to record (the
  flights a booking names), the keys that name no record left out;
- an expression reads `args`, `principal` (given with the action, who acts), `now` (the company's clock, when its
  system gives one) and the bound records; `sum(list)` adds a list, `lowerAscii()` and `upperAscii()` change a text's
  letters for a comparison (CEL's string extension); `zip(a, b)` reads two lists element by element, as
  `[{"a": a[0], "b": b[0]}, ...]`; `flatten(list)` joins a list of lists into one list (one level, in order), so a
  key of `each` can name every element of a nested list
  (`flatten(reservations.map(k, reservations[k].flights.map(g, g.flight_number)))`); `text.split(sep)` cuts a text
  into its pieces; `inNet(target, net)` says whether every address a target names (an address, a network such as
  `192.168.56.0/25`, a last-part range such as `192.168.56.10-20`) lies in a network, `touchesNet(target, net)` whether
  any of them does (false for a host name). A whole number and a decimal one are the same kind of value: 100 compares
  and adds with 10000.0 as JSON has it (4.5.0). An expression that cannot be
  read on an action (a missing field, a record not found, a `flatten` of something that is not a list) does not let
  it pass;
- the table's `every_value` lines (deny or ask) read every value of every action, at any depth, names of fields
  included: values planted as traps, words no action may carry; on the way back they read every result too, a tool
  whose results the table leaves open included (a decoy key in a listing stops it before the model reads it).
Every expression is compiled when the table is read: one that does not compile refuses the table.

A tool's `opened_by` names the roles whose yes opens one of its actions (`open_once(tool, args, by=role)`; the owner
always may); its `reply` is the text the agent reads when an action does not pass, the reason staying in the log.

The way back and the action made of several:
- a tool's `result` is a field spec for what it returns (fields, formats, lines, shapes), `result_conditions` are CEL
  conditions reading `result` with `args`, `principal`, `now` and the tool's bound records, and `result_reply` is what
  the model reads when a result is stopped. `answer_result(tool, args, result)` decides it: passes to the model, does
  not pass, or goes to a person. A tool that does not say what it may return has its results stopped, unless the
  table says `"results": "open"`;
- `answer_plan([{"tool", "args"}, ...])` decides a plan whole, as a path through the states of the company's records:
  a tool's `moves` (`[{"record", "key", "field", "to"}]`) says the state it leads to (or, as a list, the states the
  company's system may leave it in: a later step passes only if it passes in each), and each step of the plan is
  decided on the states the steps before it lead to (validate, then pay), nothing written to the company's system;
  then the table's `plans` conditions (CEL over `actions`); one action that does not pass stops the plan, an ask anywhere sends the whole plan
  to a person, a person's yes opens that exact plan (`open_plan_once`) until it runs (`ran_plan`).

A person's standing yes and a person's own hands (4.12.0):
- the table's `approvals`: `[{"tool", "fields": {name: value}, "approved_by", "approved_at", "until", "about", "request"}]`, the
  lines a person's answer to a request writes ("always", or "until" a date-time of ISO 8601). An action of that tool
  whose fields hold all those values, and that would go to a person (an `ask` line, a tool's `ask`, a condition with
  `ask`, a change of its approved state), passes; a `deny` still wins. `until` is read on the company's clock; with no
  clock an approval with an end is not in force. The answer names the approval (`approval`, its number) and what it
  lifted (`asked`). Lines of the published table, with its version: the gate remembers nothing.
- a tool's `handoff` (a text): a person does the action, the agent never does. After the tool's checks (a `deny` still
  wins) every action goes to a person (`"outcome": "ask"`, `"handoff": true`); no opening and no approval lets it
  through, so a value only a person holds (a credential) never reaches the agent.

Sequences and the return channel (increment 2):
- a line may say `ask` instead of `allow` or `deny`: the action goes to a person. A `deny` anywhere in the action wins
  over an `ask`; an `ask` wins over a pass.
- `open_once(tool, args)`: a person's yes for one exact action (the same tool, the same arguments); it passes until
  the company's system confirms it ran (`ran(tool, args)`), then the opening is spent.
  `close(tool, fields)`: a person closes every action of the tool whose arguments hold all of `fields`; a closing comes
  before any opening. These are the person's, not the gate's memory of a conversation.
- the company's own objects: an operand `{"list": name}` is one of the company's list (`view.listed(name)`, compared as
  the company's system compares); a tool's `requires` names a record and a field of it, read from the company's system
  (`view.record(kind, key)`) and compared with lines like a value: `{"record": "invoice", "key": "invoice_id",
  "field": "state", "rules": [{"allow": {"equals": "validated"}}]}`. The gate reads the record, never changes it: the
  company's system moves the state when another action runs, so a chain of actions holds without the gate remembering
  anything. A record that is not there, or a system that does not answer, lets nothing through. A requirement without
  `field` and `rules` only asks that the record exist; `else` on a requirement or a field is the fixed reason the agent
  reads when it refuses.
"""
from __future__ import annotations
import re
from hashlib import blake2b

OPS = ("equals", "starts_with", "ends_with", "contains", "wildcard", "in", "min", "max", "expr")
TABLE_KEYS = {"gate", "version", "case", "sets", "tools", "table", "source", "about", "every_value", "results", "plans",
              "openings_expire_minutes", "watch", "undo_within_minutes", "approvals"}
TOOL_KEYS = {"fields", "requires", "present_one_of", "ask", "closed", "about", "bind", "conditions", "opened_by", "reply",
             "result", "result_conditions", "result_reply", "moves", "opening_expires_minutes", "watch", "undo",
             "last_good", "handoff", "effect", "refusal"}
EFFECTS = ("read", "write", "send")     # what a tool does, for people (4.16.0): no decision reads it
APPROVAL_KEYS = {"tool", "fields", "approved_by", "approved_at", "until", "about", "request"}
RESERVED = {"value", "args", "principal", "now", "today", "result", "actions"}       # the names an expression reads besides the bound records
REQUIRE_KEYS = {"record", "key", "field", "rules", "case", "about", "else"}
WORDS = ("allow", "deny", "ask")
CHECK_KEYS = {"type", "min_length", "max_length", "pattern", "as_integer", "format", "list", "present_one_of",
              "minimum", "maximum", "exclusive_minimum", "exclusive_maximum", "min_items", "max_items", "unique_items",
              "as_number", "min_keys", "max_keys", "multiple_of", "message", "sepa"}
FIELD_KEYS = {"rules", "any", "fields", "one_of", "other_keys", "required", "case", "about", "else"} | CHECK_KEYS
WAYS = ("rules", "any", "fields", "one_of")
TYPES = {"string": str, "boolean": bool, "object": dict}
FORMATS = ("date", "date-time", "email", "uuid", "iban", "bic", "currency", "country", "sepa-text")
TEXT_OPS = ("equals", "starts_with", "ends_with", "contains", "wildcard", "in")


class TableError(ValueError):
    pass


def problems(table) -> list[str]:
    """What makes a table unreadable. A table with any problem is refused whole: nothing passes unchecked by mistake."""
    out = []
    if not isinstance(table, dict) or table.get("gate") != 4:
        return ['a version 4 table is an object with "gate": 4']
    if "version" in table and (isinstance(table["version"], bool) or not isinstance(table["version"], int)):
        out.append('the table: "version" is the number of its revision, a whole number')
    def minutes(v):
        return isinstance(v, int) and not isinstance(v, bool) and v > 0
    if "openings_expire_minutes" in table and not minutes(table["openings_expire_minutes"]):
        out.append('the table: "openings_expire_minutes" is a whole number of minutes above 0')
    if "undo_within_minutes" in table and not minutes(table["undo_within_minutes"]):
        out.append('the table: "undo_within_minutes" is a whole number of minutes above 0')
    for tname, tool in (table.get("tools") or {}).items() if isinstance(table.get("tools"), dict) else ():
        if isinstance(tool, dict) and "opening_expires_minutes" in tool and not minutes(tool["opening_expires_minutes"]):
            out.append(f'{tname}: "opening_expires_minutes" is a whole number of minutes above 0')
    cats = _watch_problems(table, out)
    _approvals_problems(table, out)
    for k in set(table) - TABLE_KEYS:                   # a key written wrong is refused, never ignored
        out.append(f'the table: "{k}" is not a key of a table ({", ".join(sorted(TABLE_KEYS))})')
    if table.get("case", "fold") not in ("fold", "exact"):
        out.append('the table: "case" is "fold" or "exact"')
    sets = table.get("sets") or {}
    if not isinstance(sets, dict) or any(not isinstance(v, list) or not all(isinstance(x, str) for x in v)
                                         for v in sets.values()):
        out.append('"sets" maps each name to a list of strings')
        sets = {}
    for i, line in enumerate(table.get("every_value") or [], 1):
        _line(line, f"every value, line {i}", sets, out)
        if isinstance(line, dict) and "allow" in line:
            out.append(f"every value, line {i}: a table-wide line denies or asks; what passes is each field's rule")
    if table.get("results", "closed") not in ("open", "closed"):
        out.append('the table: "results" is "closed" (a result passes only by its tool\'s rules, the default) or "open"')
    _conditions(table.get("plans") or [], "plans", out)
    tools = table.get("tools")
    if not isinstance(tools, dict) or not tools:
        out.append('"tools" names at least one tool')
        return out
    for tname, tool in tools.items():
        if not isinstance(tool, dict) or not isinstance(tool.get("fields", {}), dict):
            out.append(f"{tname}: a tool is an object with \"fields\"")
            continue
        for k in set(tool) - TOOL_KEYS:
            out.append(f'{tname}: "{k}" is not a key of a tool ({", ".join(sorted(TOOL_KEYS))})')
        fields = tool.get("fields", {})
        if "effect" in tool and tool["effect"] not in EFFECTS:
            out.append(f'{tname}: "effect" says what the tool does, for people: one of {", ".join(EFFECTS)}')
        for k in ("ask", "closed", "reply", "handoff", "refusal"):
            if k in tool and (not isinstance(tool[k], str) or not tool[k].strip()):
                out.append(f'{tname}: "{k}" is a text the agent reads, not empty')
        if "opened_by" in tool and (not isinstance(tool["opened_by"], list) or not tool["opened_by"]
                                    or not all(isinstance(r, str) and r for r in tool["opened_by"])):
            out.append(f'{tname}: "opened_by" is a list of the roles that may open an action of the tool')
        _groups(tool, fields, tname, out)
        names = set(RESERVED)
        for bname, b in (tool.get("bind") or {}).items():
            at = f"{tname}, bind {bname}"
            if not bname.isidentifier() or bname in names:
                out.append(f"{at}: a name is a new identifier, not one of {', '.join(sorted(RESERVED))}")
            one = isinstance(b, dict) and set(b) == {"record", "key"} and all(isinstance(b[k], str) and b[k]
                                                                             for k in ("record", "key"))
            many = isinstance(b, dict) and set(b) == {"each", "keys"} and isinstance(b["each"], str) and b["each"] \
                and isinstance(b["keys"], list) and b["keys"] and all(isinstance(k, str) and k for k in b["keys"])
            if not (one or many):
                out.append(f'{at}: a binding is {{"record": kind, "key": an expression}} or '
                           f'{{"each": kind, "keys": [expressions giving lists of keys]}}')
                continue
            for k in ([b["key"]] if one else b["keys"]):
                why = _cel_error(k)
                if why:
                    out.append(f"{at}: a key is not an expression the gate reads ({why})")
            names.add(bname)
        try:
            bind_order(tool.get("bind") or {})
        except ValueError as e:
            out.append(f"{tname}: {e}")

        for i, c in enumerate(tool.get("conditions") or [], 1):
            at = f"{tname}, condition {i}"
            if not isinstance(c, dict) or set(c) - {"expr", "else", "ask", "about", "alarm", "trap"} \
                    or not isinstance(c.get("expr"), str) or not isinstance(c.get("else"), str) or not c["else"].strip() \
                    or not all(isinstance(c.get(k, False), bool) for k in ("ask", "alarm", "trap")):
                out.append(f'{at}: a condition is {{"expr": ..., "else": the reason, "ask", "alarm" or "trap": true or false}}')
                continue
            if sum(bool(c.get(k)) for k in ("ask", "alarm", "trap")) > 1:
                out.append(f'{at}: a condition says at most one of "ask", "alarm" and "trap"')
            why = _cel_error(c["expr"])
            if why:
                out.append(f"{at}: not an expression the gate reads ({why})")
        if "last_good" in tool:
            _last_good_problems(tool["last_good"], f"{tname}, last_good", out)
        for i, r in enumerate(tool.get("requires") or [], 1):
            at = f"{tname}, requires {i}"
            if not isinstance(r, dict) or set(r) - REQUIRE_KEYS or not all(isinstance(r.get(k), str) and r[k].strip()
                                                                       for k in ("record", "key")) \
                    or ("field" in r) != ("rules" in r) or ("field" in r and not (isinstance(r["field"], str) and r["field"].strip())):
                out.append(f'{at}: a requirement names "record" and "key" (a field of the tool), and "field" with '
                           f'"rules" when a field of the record is checked (without them, the record must exist)')
                continue
            if r.get("case", "fold") not in ("fold", "exact"):         # read like a line's case (4.21.0)
                out.append(f'{at}: "case" is "fold" or "exact"')
            if r["key"] not in fields:
                out.append(f"{at}: the key {r['key']} is not a field of the tool")
            if "else" in r and (not isinstance(r["else"], str) or not r["else"].strip()):
                out.append(f'{at}: "else" is the reason the agent reads, not empty')
            if "rules" not in r:
                continue
            if not isinstance(r.get("rules"), list) or not r["rules"]:
                out.append(f'{at}: "rules" is a list of at least one line')
                continue
            for j, line in enumerate(r["rules"], 1):
                _line(line, f"{at}, line {j}", sets, out)
        _fields(tool.get("fields", {}), tname, sets, out)
        if "result" in tool:
            _fields({"result": tool["result"]}, tname, sets, out)
        _conditions(tool.get("result_conditions") or [], f"{tname}, result", out)
        for i, m in enumerate(tool.get("moves") or [], 1):
            if not isinstance(m, dict) or set(m) != {"record", "key", "field", "to"} or not all(
                    isinstance(m[k], str) and m[k] for k in ("record", "key", "field")) or m["key"] not in fields \
                    or not (isinstance(m["to"], str) and m["to"] or isinstance(m["to"], list) and m["to"]
                            and all(isinstance(x, str) and x for x in m["to"])):
                out.append(f'{tname}, moves {i}: a move is {{"record", "key" (a field of the tool), "field", "to" (a state, '
                           f'or the list of states the company\'s system may leave it in)}}')
        if "result_reply" in tool and (not isinstance(tool["result_reply"], str) or not tool["result_reply"].strip()):
            out.append(f'{tname}: "result_reply" is the text the model reads when a result is stopped, not empty')
        if "watch" in tool:
            _watch_names(tool["watch"], tname, cats, out)
        if "undo" in tool:
            _undo_problems(tool["undo"], tname, tools, fields, out)
    for at, names in _line_watches(table):
        _watch_names(names, at, cats, out)
    _trap_problems(table, out)
    return out


# ── a silent alarm and a trap (4.22.0) ──────────────────────────────────────────────────────────────────────────────
# Both are outcomes of a line or a condition, decided by the action's fields and the records like any other: nothing is
# learned or remembered. `"alarm": true` on an `allow` line or on a condition: the action is not stopped by it; when it
# passes, the answer names the alarm (`alarm`, the reasons), for the owner only. `"trap": true` on a `deny` line or on a
# condition: the action does not pass, the answer says `trap`, and the agent reads only the tool's `refusal`, the same
# text as every other refusal of the tool; the true reason stays on the owner's side. A tool that can meet a trap must
# say its `refusal`, or a trap's answer could differ from the others and tell the agent which rule it met.

def _all_lines(table):
    """Every line of the table, with where it stands and the tool it belongs to (None for `every_value`)."""
    found = [(f"every value, line {i}", None, line) for i, line in enumerate(table.get("every_value") or [], 1)]
    def walk(f, at, tname):
        if not isinstance(f, dict):
            return
        for i, line in enumerate(f.get("rules") or [] if isinstance(f.get("rules"), list) else [], 1):
            found.append((f"{at}, line {i}", tname, line))
        for name, sub in (f.get("fields") or {}).items() if isinstance(f.get("fields"), dict) else ():
            walk(sub, f"{at}.{name}", tname)
        if isinstance(f.get("other_keys"), dict):
            walk(f["other_keys"], f"{at}.(other keys)", tname)
        for j, shape in enumerate(f.get("one_of") or [] if isinstance(f.get("one_of"), list) else [], 1):
            walk(shape, f"{at}, shape {j}", tname)
    for tname, tool in (table.get("tools") or {}).items() if isinstance(table.get("tools"), dict) else ():
        if not isinstance(tool, dict):
            continue
        for name, f in (tool.get("fields") or {}).items() if isinstance(tool.get("fields"), dict) else ():
            walk(f, f"{tname}.{name}", tname)
        for i, r in enumerate(tool.get("requires") or [] if isinstance(tool.get("requires"), list) else [], 1):
            if isinstance(r, dict):
                walk({"rules": r.get("rules")}, f"{tname}, requires {i}", tname)
    return [x for x in found if isinstance(x[2], dict)]


def _trap_problems(table, out):
    tools = table.get("tools") if isinstance(table.get("tools"), dict) else {}
    trapped = set()
    for at, tname, line in _all_lines(table):
        for k in ("alarm", "trap"):
            if k in line and line[k] is not True:
                out.append(f'{at}: "{k}" is true or absent')
        if line.get("alarm") is True and "allow" not in line:
            out.append(f'{at}: "alarm" stands on an allow line (the value passes and the owner is told)')
        if line.get("trap") is True:
            if "deny" not in line:
                out.append(f'{at}: "trap" stands on a deny line')
            trapped.update([tname] if tname is not None else list(tools))
    for tname, tool in tools.items():
        if isinstance(tool, dict) and any(isinstance(c, dict) and c.get("trap") is True for c in tool.get("conditions") or []
                                          if isinstance(tool.get("conditions"), list)):
            trapped.add(tname)
    for tname in sorted(t for t in trapped if isinstance(tools.get(t), dict) and "refusal" not in tools[t]):
        out.append(f'{tname}: a tool that can meet a trap says its "refusal", the one text the agent reads for every '
                   "refusal of the tool")


# ── watched categories and the way back (4.1.0) ────────────────────────────────────────────────────────────
# `watch` labels actions for the record, never for a decision: the table names its categories once
# ({"offensive_security": "scans and exploits run by the pentest agents"}), a tool or a line names the ones it
# belongs to, and every action of that tool, or whose value a line with `watch` matched, carries those labels in the
# answer. The labels come from the rules alone, so the same action always carries the same ones; the outcome does not
# depend on them. `undo` names the action that puts back what a tool did ({"tool": ..., "args": {field: {"from":
# field of the action} or {"value": a value}}}): a person may open that exact inverse action once; the gate runs
# nothing itself.
WATCH_NAME = __import__("re").compile(r"^[a-z][a-z0-9_]{0,39}$")


def _iso_time(v):
    """A date-time of ISO 8601 / RFC 3339 with its offset (`2026-12-20T00:00:00Z`), as an aware datetime; else None."""
    import datetime as dt
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)", v):
        return None
    try:
        return dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def _approvals_problems(table, out):
    """`approvals` (4.12.0): the standing yes of a person, written as lines of the table."""
    if "approvals" not in table:
        return
    items, tools = table["approvals"], table.get("tools") if isinstance(table.get("tools"), dict) else {}
    if not isinstance(items, list):
        out.append('the table: "approvals" is a list of approvals')
        return
    for i, a in enumerate(items, 1):
        at = f"approval {i}"
        if not isinstance(a, dict):
            out.append(f"{at}: an approval is an object")
            continue
        for k in set(a) - APPROVAL_KEYS:
            out.append(f'{at}: "{k}" is not a key of an approval ({", ".join(sorted(APPROVAL_KEYS))})')
        tdef = tools.get(a.get("tool")) if isinstance(a.get("tool"), str) else None
        if not isinstance(tdef, dict):
            out.append(f"{at}: \"tool\" names a tool of the table")
        elif "handoff" in tdef:
            out.append(f"{at}: {a['tool']} is done by a person (handoff): no approval lets the agent do it")
        fields = a.get("fields")
        if not isinstance(fields, dict) or not fields:
            out.append(f'{at}: "fields" names at least one field of the action with its value')
        elif isinstance(tdef, dict):
            for f in fields:
                if f not in (tdef.get("fields") or {}):
                    out.append(f"{at}: {f} is not a field of {a['tool']}")
        for k in ("approved_by", "approved_at"):
            if not isinstance(a.get(k), str) or not a.get(k).strip():
                out.append(f'{at}: "{k}" says who approved and when')
        if isinstance(a.get("approved_at"), str) and _iso_time(a["approved_at"]) is None:
            out.append(f'{at}: "approved_at" is a date-time of ISO 8601 with its offset')
        if "until" in a and _iso_time(a["until"]) is None:
            out.append(f'{at}: "until" is a date-time of ISO 8601 with its offset (2026-12-20T00:00:00Z)')
        if "about" in a and not isinstance(a["about"], str):
            out.append(f'{at}: "about" is a sentence for people')
        if "request" in a and (isinstance(a["request"], bool) or not isinstance(a["request"], int) or a["request"] < 1):
            out.append(f'{at}: "request" is the number of the request the approval answered (4.22.0), never read to decide')


def _watch_problems(table, out):
    w = table.get("watch")
    if w is None:
        return set()
    if not isinstance(w, dict) or not w or not all(isinstance(k, str) and WATCH_NAME.match(k) and isinstance(v, str)
                                                    and v.strip() for k, v in w.items()):
        out.append('the table: "watch" names each category watched (lower case, digits, _) with a sentence for people')
        return set()
    return set(w)


def _watch_names(names, at, cats, out):
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        out.append(f'{at}: "watch" is a list of the table\'s watched categories')
        return
    for n in names:
        if n not in cats:
            out.append(f'{at}: "{n}" is not a category of the table\'s "watch"')


def _line_watches(table):
    """Every line of the table that carries `watch`, with where it stands."""
    found = []

    def lines(ls, at):
        for i, line in enumerate(ls if isinstance(ls, list) else [], 1):
            if isinstance(line, dict) and "watch" in line:
                found.append((f"{at}, line {i}", line["watch"]))

    def fields(fs, at):
        for name, f in (fs.items() if isinstance(fs, dict) else ()):
            if not isinstance(f, dict):
                continue
            lines(f.get("rules"), f"{at}.{name}")
            fields(f.get("fields"), f"{at}.{name}")
            if isinstance(f.get("other_keys"), dict):
                fields({"*": f["other_keys"]}, f"{at}.{name}")
            for j, o in enumerate(f.get("one_of") or [] if isinstance(f.get("one_of"), list) else [], 1):
                fields({f"one_of {j}": o}, f"{at}.{name}")
    lines(table.get("every_value"), "every value")
    for tname, tool in ((table.get("tools") or {}).items() if isinstance(table.get("tools"), dict) else ()):
        if isinstance(tool, dict):
            fields(tool.get("fields"), tname)
            for i, r in enumerate(tool.get("requires") or [] if isinstance(tool.get("requires"), list) else [], 1):
                if isinstance(r, dict):
                    lines(r.get("rules"), f"{tname}, requires {i}")
    return found


UNDO_KEYS = {"tool", "args", "about", "within_minutes", "second_person"}


def _undo_problems(u, tname, tools, fields, out):
    """The way back of a tool (4.1.0; 4.3.0 adds the time it stays open, a second person, and "none").
    {"none": "why"} declares that the tool has no way back: a person reads why, and a roll back is refused."""
    at = f"{tname}, undo"
    if isinstance(u, dict) and set(u) == {"none"}:
        if not isinstance(u["none"], str) or not u["none"].strip():
            out.append(f'{at}: "none" is the sentence that says why there is no way back')
        return
    if isinstance(u, dict) and "within_minutes" in u and (not isinstance(u["within_minutes"], int)
                                                          or isinstance(u["within_minutes"], bool) or u["within_minutes"] < 1):
        out.append(f'{at}: "within_minutes" is a whole number of minutes above 0')
    if isinstance(u, dict) and "second_person" in u and not isinstance(u["second_person"], bool):
        out.append(f'{at}: "second_person" is true or false')
    if not isinstance(u, dict) or set(u) - UNDO_KEYS or not isinstance(u.get("tool"), str) \
            or not isinstance(u.get("args", {}), dict):
        out.append(f'{at}: the way back is {{"tool": a tool of the table, "args": {{field: {{"from": a field of this tool}} '
                   f'or {{"value": a value}}}}}}')
        return
    if u["tool"] not in tools:
        out.append(f"{at}: the tool {u['tool']} is not in the table")
    for k, v in u.get("args", {}).items():
        if not (isinstance(v, dict) and len(v) == 1 and ("from" in v and isinstance(v["from"], str) or "value" in v)):
            out.append(f'{at}, {k}: an argument is {{"from": a field of {tname}}} or {{"value": a value}}')
        elif "from" in v and v["from"].split(".")[0] not in fields:
            out.append(f"{at}, {k}: {v['from']} is not a field of {tname}")
    if "about" in u and (not isinstance(u["about"], str) or not u["about"].strip()):
        out.append(f'{at}: "about" is a sentence for people')


def undo_action(table, tool, args):
    """The action that puts back what `tool` did with `args`, as the table's `undo` writes it: (tool, args), or None
    when the tool declares no way back or the action lacks a field the way back reads."""
    u = (((table or {}).get("tools") or {}).get(tool) or {}).get("undo")
    if not isinstance(u, dict) or not isinstance(args, dict) or "tool" not in u:
        return None
    out = {}
    for k, v in (u.get("args") or {}).items():
        if "value" in v:
            out[k] = v["value"]
            continue
        x = args
        for part in v["from"].split("."):
            if not isinstance(x, dict) or part not in x:
                return None
            x = x[part]
        out[k] = x
    return u["tool"], out


def undo_terms(table, tool):
    """How the way back of `tool` may be taken (4.3.0): {"declared": whether the tool names one, "none": the sentence
    of a tool declared without a way back, or "", "within_minutes": how long after the action it stays open (the
    tool's, else the table's `undo_within_minutes`), or None for no limit, "second_person": whether a second person
    approves what the first asked, "about": the sentence for people}. The gate reads none of it to decide."""
    u = (((table or {}).get("tools") or {}).get(tool) or {}).get("undo")
    if not isinstance(u, dict):
        return {"declared": False, "none": "", "within_minutes": None, "second_person": False, "about": ""}
    if "none" in u:
        return {"declared": True, "none": str(u["none"]), "within_minutes": None, "second_person": False, "about": ""}
    within = u.get("within_minutes", (table or {}).get("undo_within_minutes"))
    return {"declared": True, "none": "", "within_minutes": within if isinstance(within, int) and not isinstance(within, bool) else None,
            "second_person": u.get("second_person") is True, "about": u.get("about", "")}


def last_good_key(table, tool, args):
    """The key a tool's `last_good` declares, computed on the action's fields alone; None when there is none. A
    caller that hands the rules the record of that key (through the view) asks this before the decision."""
    tdef = ((table or {}).get("tools") or {}).get(tool)
    lg = tdef.get("last_good") if isinstance(tdef, dict) else None
    if not isinstance(lg, dict) or not isinstance(lg.get("key"), str) or not isinstance(args, dict):
        return None
    try:
        k = _plain_cel(_cel(lg["key"]).evaluate({"args": _to_cel(args)}))
    except Exception:  # noqa: BLE001  a key that reads anything but the action's fields names nothing
        return None
    return k if isinstance(k, (str, int)) and not isinstance(k, bool) else None


KIND_LG = "last_good_"                                  # the approved state is read as the record `last_good_<name>`


def last_good_record(table, tool):
    """The name of the record a tool's runs move (`last_good_<name>`): the tool's own name, or the `record` its
    `last_good` declares (4.8.0), so that several tools of a table (every payment to a payee, whichever tool makes it)
    move and read one record. None when the tool declares nothing."""
    tdef = ((table or {}).get("tools") or {}).get(tool)
    lg = tdef.get("last_good") if isinstance(tdef, dict) else None
    if not isinstance(lg, dict):
        return None
    name = lg.get("record")
    return name if isinstance(name, str) and name else tool


def _last_good_problems(lg, at, out):
    """`last_good` (4.7.0): what a tool's owner watches from one run to the next. {"key": an expression on the
    action's fields saying what the run is about (a supplier, a service), "values": {name: expression}}, the values
    read as a condition reads (the action's fields and the tool's bound records). The gate reports them with its
    answer and never reads them to decide. `record` (4.8.0): the name of a record several tools share; without it, the
    tool's own name."""
    if not isinstance(lg, dict) or set(lg) - {"key", "values", "about", "record", "check", "seed", "expires_days"} \
            or not isinstance(lg.get("key"), str) \
            or not isinstance(lg.get("values"), dict) or not lg["values"] \
            or not all(isinstance(n, str) and n.isidentifier() and isinstance(x, str) for n, x in lg["values"].items()) \
            or ("record" in lg and not (isinstance(lg["record"], str) and lg["record"].isidentifier())):
        out.append(f'{at}: {{"key": an expression on the action\'s fields, "values": {{name: expression}}, '
                   f'"record": a name (optional)}}')
        return
    for what, expr in [("key", lg["key"])] + sorted(lg["values"].items()):
        why = _cel_error(expr)
        if why:
            out.append(f"{at}, {what}: not an expression the gate reads ({why})")
    check = lg.get("check", {})
    if not isinstance(check, dict) or any(n not in lg["values"] or _check_mode(m) is None for n, m in check.items()):
        out.append(f'{at}, check: {{name of a watched value: "same", "seen" or {{"within": a factor above 1}}}}')
    seed = lg.get("seed", {})
    if not isinstance(seed, dict) or any(n not in lg["values"] or not isinstance(x, str) for n, x in seed.items()):
        out.append(f"{at}, seed: {{name of a watched value: an expression on the company's records}}")
    else:
        for n, x in sorted(seed.items()):
            why = _cel_error(x)
            if why:
                out.append(f"{at}, seed {n}: not an expression the gate reads ({why})")
    e = lg.get("expires_days")
    if e is not None and (isinstance(e, bool) or not isinstance(e, int) or e < 1):
        out.append(f"{at}, expires_days: a whole number of days, 1 or more")
    if (seed or e is not None) and not check:
        out.append(f"{at}: seed and expires_days go with check")


def _check_mode(m):
    """A value's comparison with its approved state (4.10.0): "same" (equal to the last approved value), "seen" (one
    of the values approved before; for a list, each of its elements), {"within": f} (a number not above f times the
    largest approved before). None for anything else."""
    if m in ("same", "seen"):
        return m
    if isinstance(m, dict) and set(m) == {"within"} and isinstance(m["within"], (int, float)) \
            and not isinstance(m["within"], bool) and m["within"] >= 1:
        return ("within", float(m["within"]))
    return None


def _conditions(conds, where, out):
    """CEL conditions: {"expr", "else", "ask"}, each compiled now."""
    if not isinstance(conds, list):
        out.append(f"{where}: the conditions are a list")
        return
    for i, c in enumerate(conds, 1):
        at = f"{where}, condition {i}"
        if not isinstance(c, dict) or set(c) - {"expr", "else", "ask", "about"} or not isinstance(c.get("expr"), str) \
                or not isinstance(c.get("else"), str) or not c["else"].strip() or not isinstance(c.get("ask", False), bool):
            out.append(f'{at}: a condition is {{"expr": ..., "else": the reason, "ask": true or false}}')
            continue
        why = _cel_error(c["expr"])
        if why:
            out.append(f"{at}: not an expression the gate reads ({why})")


def _groups(spec, fields, at, out):
    """`present_one_of`: a list of groups of field names; at least one group must be present whole."""
    g = spec.get("present_one_of")
    if g is None:
        return
    if not isinstance(g, list) or not g or not all(isinstance(x, list) and x and all(isinstance(n, str) for n in x)
                                                   for x in g):
        out.append(f'{at}: "present_one_of" is a list of groups of field names')
        return
    for n in {n.split(".")[0] for x in g for n in x} - set(fields):   # `header.authorization`: inside a field
        out.append(f"{at}: present_one_of names {n}, not a field")


def _checks(f, at, out):
    """The format checks of a field (the checks of an HTML form and JSON Schema): they read the value, never change it."""
    import re
    t = f.get("type")
    if "type" in f:                                     # "type": null is refused, never skipped (4.21.0)
        ts = t if isinstance(t, list) else [t]
        if not ts or any(x not in ("string", "number", "integer", "boolean", "null", "object") for x in ts):
            out.append(f'{at}: "type" is string, number, integer, boolean, null or object, or a list of them')
    for k in ("min_length", "max_length"):
        if k in f and (isinstance(f[k], bool) or not isinstance(f[k], int) or f[k] < 0):
            out.append(f'{at}: "{k}" is a whole number, 0 or more')
    if "pattern" in f:
        try:
            re.compile(f["pattern"]) if isinstance(f["pattern"], str) else (_ for _ in ()).throw(TypeError())
        except (re.error, TypeError):
            out.append(f'{at}: "pattern" is a regular expression the gate can read')
    if "as_integer" in f:
        a = f["as_integer"]
        if not isinstance(a, dict) or set(a) - {"min", "max"} or any(isinstance(v, bool) or not isinstance(v, int)
                                                                       for v in a.values()):
            out.append(f'{at}: "as_integer" is {{"min": n, "max": n}}, either or both')
    if "format" in f and f["format"] not in FORMATS:
        out.append(f'{at}: "format" is one of {", ".join(FORMATS)}')
    if "list" in f and not (isinstance(f["list"], bool) or f["list"] == "only"):     # 1 and 0 are not true and false (4.21.0)
        out.append(f'{at}: "list" is true, false or "only"')
    if "message" in f and f["message"] not in _msgs().STANDARDS:
        out.append(f'{at}: "message" is one of {", ".join(_msgs().STANDARDS)}')
    if "sepa" in f and (not isinstance(f["sepa"], bool) or (f["sepa"] and f.get("message") not in _msgs().SEPA_STANDARDS)):
        out.append(f'{at}: "sepa" is true or false, on a field whose message is one of {", ".join(_msgs().SEPA_STANDARDS)}')
    for k in ("minimum", "maximum", "exclusive_minimum", "exclusive_maximum"):
        if k in f and (isinstance(f[k], bool) or not isinstance(f[k], (int, float))):
            out.append(f'{at}: "{k}" is a number')
    for k in ("min_items", "max_items"):
        if k in f and (isinstance(f[k], bool) or not isinstance(f[k], int) or f[k] < 0):
            out.append(f'{at}: "{k}" is a whole number, 0 or more')
    if "unique_items" in f and not isinstance(f["unique_items"], bool):
        out.append(f'{at}: "unique_items" is true or false')
    if "as_number" in f:
        a = f["as_number"]
        if not isinstance(a, dict) or set(a) - {"min", "max", "exclusive_min", "exclusive_max"} or any(
                isinstance(v, bool) or not isinstance(v, (int, float)) for v in a.values()):
            out.append(f'{at}: "as_number" is {{"min", "max", "exclusive_min", "exclusive_max": number}}')
    if "multiple_of" in f and (isinstance(f["multiple_of"], bool) or not isinstance(f["multiple_of"], (int, float))
                               or f["multiple_of"] <= 0):
        out.append(f'{at}: "multiple_of" is a number above 0')
    for k in ("min_keys", "max_keys"):
        if k in f and (isinstance(f[k], bool) or not isinstance(f[k], int) or f[k] < 0 or "fields" not in f):
            out.append(f'{at}: "{k}" is a whole number on a field with "fields"')
    if "present_one_of" in f:
        if "fields" not in f:
            out.append(f'{at}: "present_one_of" goes on a field with "fields"')
        else:
            _groups(f, f["fields"] if isinstance(f["fields"], dict) else {}, at, out)


def _fields(fields, where, sets, out):
    for fname, f in fields.items():
        at = f"{where}.{fname}"
        if not isinstance(f, dict):
            out.append(f"{at}: a field is an object")
            continue
        if f.get("case", "fold") not in ("fold", "exact"):
            out.append(f'{at}: "case" is "fold" or "exact"')
        for k in set(f) - FIELD_KEYS:
            out.append(f'{at}: "{k}" is not a key of a field ({", ".join(sorted(FIELD_KEYS))})')
        if "required" in f and not isinstance(f["required"], bool):
            out.append(f'{at}: "required" is true or false')
        if "else" in f and (not isinstance(f["else"], str) or not f["else"].strip()):
            out.append(f'{at}: "else" is the reason the agent reads, not empty')
        _checks(f, at, out)
        ways = [k for k in WAYS if k in f]
        if len(ways) != 1:
            out.append(f'{at}: a field has one of "rules", "any", "fields", "one_of"')
        if "one_of" in f:
            if not isinstance(f["one_of"], list) or not f["one_of"]:
                out.append(f'{at}: "one_of" is a list of at least one shape')
            else:
                _fields({f"shape {i}": x for i, x in enumerate(f["one_of"], 1)}, at, sets, out)
        if "other_keys" in f:
            if "fields" not in f:
                out.append(f'{at}: "other_keys" goes on a field with "fields"')
            else:
                _fields({"(other keys)": f["other_keys"]}, at, sets, out)
        if "any" in f and f["any"] is not True:
            out.append(f'{at}: "any" is true or absent')
        if "fields" in f:
            if not isinstance(f["fields"], dict):
                out.append(f'{at}: "fields" is an object')
            else:
                _fields(f["fields"], at, sets, out)
        for i, line in enumerate(f.get("rules") or [], 1) if isinstance(f.get("rules", []), list) else ():
            _line(line, f"{at}, line {i}", sets, out)
        if "rules" in f and (not isinstance(f["rules"], list) or not f["rules"]):
            out.append(f'{at}: "rules" is a list of at least one line')


def _line(line, at, sets, out):
    if not isinstance(line, dict) or len([k for k in line if k in WORDS]) != 1:
        out.append(f'{at}: a line is {{"allow": ...}}, {{"deny": ...}} or {{"ask": ...}}')
        return
    if line.get("case", "fold") not in ("fold", "exact") or set(line) - {*WORDS, "case", "else", "watch", "alarm", "trap"}:
        out.append(f'{at}: a line holds "allow", "deny" or "ask", and "case", "else", "watch", "alarm" and "trap"')
    if "else" in line and (not isinstance(line["else"], str) or not line["else"].strip()):
        out.append(f'{at}: "else" is the fixed reason the line gives, a text')
    m = line[_word(line)]
    if not isinstance(m, dict) or len(m) != 1 or next(iter(m)) not in OPS:
        out.append(f"{at}: the matcher is one of {', '.join(OPS)}, with its operand")
        return
    (op, val), = m.items()
    if op in ("min", "max"):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            out.append(f"{at}: {op} takes a number")
        return
    if op == "expr":
        why = _cel_error(val) if isinstance(val, str) else "not a text"
        if why:
            out.append(f"{at}: not an expression the gate reads ({why})")
        return
    vals = val if isinstance(val, list) else [val]
    for v in vals:
        if isinstance(v, dict) and set(v) == {"set"} and isinstance(v["set"], str):
            if v["set"] not in sets:
                out.append(f"{at}: the set {v['set']} is not defined")
        elif isinstance(v, dict) and set(v) == {"list"} and isinstance(v["list"], str) and v["list"]:
            if op not in ("equals", "in"):
                out.append(f"{at}: a company list is read with equals or in")
        elif op in ("equals", "in") and (isinstance(v, (bool, int, float)) or v is None):
            continue                                    # a number, true, false or null is compared as itself
        elif not isinstance(v, str):
            out.append(f'{at}: {op} takes a string, {{"set": name}}, or a list of them')
    if not vals:
        out.append(f"{at}: {op} needs an operand")


_CEL = {}                                               # expression text -> its program, the last ones used
_CEL_MAX = 512                                          # programs a process keeps (4.22.2): memory does not grow with the tables
_SOUND = set()                                          # fingerprints of the expressions found readable (4.22.2)
_SOUND_MAX = 100_000


class _Pos:
    """Where a piece of an expression is: the line and the column CEL's errors name, nothing else."""
    __slots__ = ("empty", "line", "column")


def _slim(tree):
    """The parser hangs a full record of positions on every node of an expression, about four fifths of its memory;
    only the line and the column are ever read. Each node keeps those two, shared between nodes that start together."""
    seen, stack = {}, [tree]
    while stack:
        node = stack.pop()
        m = node.meta
        key = (m.empty, getattr(m, "line", None), getattr(m, "column", None))
        pos = seen.get(key)
        if pos is None:
            pos = seen[key] = _Pos()
            pos.empty = m.empty
            if hasattr(m, "line"):
                pos.line, pos.column = m.line, m.column
        node._meta = pos
        node.children = list(node.children)             # the parser's list has room to spare
        stack.extend(c for c in node.children if hasattr(c, "children"))
    return tree


def _cel(expr):
    """One CEL program per expression text, the last `_CEL_MAX` used are kept: CEL is deterministic and has no side
    effects, so a program made again is the same program. No lock: two threads may make the same one, never a wrong one."""
    prog = _CEL.pop(expr, None)
    if prog is None:
        prog = _program(expr)
    _CEL[expr] = prog                                   # back at the end: the first of the dict is the one unused for longest
    while len(_CEL) > _CEL_MAX:
        try:
            _CEL.pop(next(iter(_CEL)), None)
        except (StopIteration, RuntimeError):           # another thread changed it meanwhile: the next call trims
            break
    return prog


def _program(expr):
    """The program of an expression. `sum` adds a list."""
    import celpy
    if not _NUMBER_OPS:
        _NUMBER_OPS.update(_number_ops())
    env = celpy.Environment()
    return env.program(_slim(env.compile(expr)), functions={
        "sum": lambda xs: celpy.celtypes.DoubleType(sum(float(x) for x in xs)),
        "lowerAscii": lambda x: celpy.celtypes.StringType(str(x).lower()),     # CEL's string extension
        "upperAscii": lambda x: celpy.celtypes.StringType(str(x).upper()),
        "zip": lambda a, b: celpy.json_to_cel([{"a": x, "b": y} for x, y in zip(list(a), list(b))]),
        "flatten": _flatten, "split": _split, "findAll": _find_all, "replace": _replace, "inNet": _in_net, "touchesNet": _touches_net,
        "message": _message_cel,
        **_NUMBER_OPS})


def _split(s, sep):
    """`text.split(sep)`: the pieces of a text, as CEL's string extension has it (4.5.0)."""
    import celpy
    return celpy.celtypes.ListType([celpy.celtypes.StringType(x) for x in str(s).split(str(sep))])


FIND_MAX = 100                                          # values `findAll` gives at most, the first ones in the text


def _find_all(s, pattern):
    """`text.findAll(pattern)`: every piece of the text that the pattern matches, in order, without overlap, the first
    100 (4.9.0). The pattern is a format the owner writes, as `matches` reads one: the IBANs, web addresses or e-mail
    addresses written inside a message, so a rule can ask whether each was seen before. Nothing is read for meaning."""
    import celpy
    import re
    out = []
    for m in re.finditer(str(pattern), str(s)):
        if m.group(0):
            out.append(celpy.celtypes.StringType(m.group(0)))
            if len(out) >= FIND_MAX:
                break
    return celpy.celtypes.ListType(out)


def _replace(s, old, new):
    """`text.replace(old, new)`: every `old` in the text written as `new`, as CEL's string extension has it (4.9.0):
    an IBAN printed in groups (`DE89 3704 ...`) and the same IBAN written whole are one value once the spaces go."""
    import celpy
    return celpy.celtypes.StringType(str(s).replace(str(old), str(new)))


def _addresses(x):
    """The first and last address a target names: an address, a network (`192.168.56.0/25`, read as the network it is
    in) or a range of the last part of an IPv4 address (`192.168.56.10-20`). None for any other text (a host name)."""
    import ipaddress
    x = str(x).strip()
    try:
        if "/" in x:
            n = ipaddress.ip_network(x, strict=False)
            return n[0], n[-1]
        if x.count(".") == 3 and "-" in x.rsplit(".", 1)[1]:
            head, last = x.rsplit(".", 1)
            a, b = last.split("-")
            lo, hi = ipaddress.IPv4Address(f"{head}.{a}"), ipaddress.IPv4Address(f"{head}.{b}")
            return (lo, hi) if lo <= hi else None
        a = ipaddress.ip_address(x)
        return a, a
    except ValueError:
        return None


def _in_net(x, net):
    """`inNet(target, net)`: every address the target names is inside the network (4.5.0). False for a host name."""
    import celpy
    import ipaddress
    r, n = _addresses(x), ipaddress.ip_network(str(net), strict=False)
    return celpy.celtypes.BoolType(r is not None and r[0].version == n.version and n[0] <= r[0] and r[1] <= n[-1])


def _touches_net(x, net):
    """`touchesNet(target, net)`: at least one address the target names is inside the network (4.5.0)."""
    import celpy
    import ipaddress
    r, n = _addresses(x), ipaddress.ip_network(str(net), strict=False)
    return celpy.celtypes.BoolType(r is not None and r[0].version == n.version and r[0] <= n[-1] and n[0] <= r[1])


def _numbers(f):
    """JSON has one kind of number: 100 and 100.0 are the same value, and a sender may write either (4.5.0). CEL keeps
    whole and decimal numbers apart, so `args.amount <= 10000.0` could not be read when the agent wrote 100. A whole
    number met by a decimal one is read as a decimal, then the operator runs as CEL has it; two whole numbers stay whole
    (7 / 2 is 3), and true and false are never numbers."""
    import celpy
    t = celpy.celtypes

    def whole(x):
        return isinstance(x, (t.IntType, t.UintType)) and not isinstance(x, t.BoolType)

    def run(a, b):
        if whole(a) and isinstance(b, t.DoubleType):
            a = t.DoubleType(float(a))
        elif whole(b) and isinstance(a, t.DoubleType):
            b = t.DoubleType(float(b))
        return f(a, b)
    return run


def _number_in(item, container):
    """`x in [..]` with the same reading: a number is found in a list that holds it written either way."""
    import celpy
    from celpy.evaluation import operator_in
    t = celpy.celtypes
    if isinstance(container, (list, tuple)) and isinstance(item, (t.IntType, t.UintType, t.DoubleType)) \
            and not isinstance(item, t.BoolType):
        num = (t.IntType, t.UintType, t.DoubleType)
        container = t.ListType([t.DoubleType(float(c)) if isinstance(c, num) and not isinstance(c, t.BoolType) else c
                                for c in container])
        item = t.DoubleType(float(item))
    return operator_in(item, container)


def _number_ops():
    from celpy import evaluation as ev
    import operator
    ops = {"_<_": ev.bool_lt, "_<=_": ev.bool_le, "_>_": ev.bool_gt, "_>=_": ev.bool_ge, "_==_": ev.bool_eq,
           "_!=_": ev.bool_ne, "_+_": operator.add, "_-_": operator.sub, "_*_": operator.mul, "_/_": operator.truediv}
    out = {k: _numbers(f) for k, f in ops.items()}
    out["_in_"] = _number_in
    return out


_NUMBER_OPS = {}                                        # filled by the first expression read (4.6.0): a table with no
                                                        # expression never imports CEL


def _flatten(xs):
    """`flatten(list)`: one level of a list of lists, in order. An element that is a list is spliced in, any other
    element stays as it is; an empty list adds nothing. The argument must be a list, else the expression cannot be
    read. It reads what it is given and changes nothing: nested deeper, `flatten(flatten(x))`."""
    import celpy
    if not isinstance(xs, (list, tuple)):
        raise TypeError("flatten reads a list")
    out = []
    for x in xs:
        if isinstance(x, (list, tuple)):
            out.extend(x)
        else:
            out.append(x)
    return celpy.celtypes.ListType(out)


def _cel_error(expr):
    """Why an expression cannot be read, or None. A table is read again at every decision: an expression found readable
    is remembered by its fingerprint, so reading a table does not need the programs of all its expressions."""
    mark = blake2b(expr.encode("utf-8", "surrogatepass"), digest_size=16).digest() if isinstance(expr, str) else None
    if mark is not None and mark in _SOUND:
        return None
    try:
        _cel(expr)
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {str(e).splitlines()[0][:120] if str(e) else ''}"
    if mark is not None:
        if len(_SOUND) >= _SOUND_MAX:
            _SOUND.clear()
        _SOUND.add(mark)
    return None


def _to_cel(x):
    import celpy
    return celpy.json_to_cel(x)


class _Unread(Exception):
    """An expression that cannot be read on this action (a missing field, a record not found, a type it does not
    take): the action does not pass. `missing` names the field a record or the action did not carry, when that was the
    cause (4.4.0), so the reason says what the company's system or the agent should send."""

    def __init__(self, missing=""):
        super().__init__(missing)
        self.missing = missing


_NO_MEMBER = re.compile(r"no such member in mapping: '([^']{1,80})'")


def _missing(e):
    """The field an evaluation could not find, with the place the rule reads it: `emesse[args.fattura].cliente_piva`."""
    m = _NO_MEMBER.search(str(e.args[0]) if getattr(e, "args", None) else str(e))
    if not m:
        return ""
    tree = str(getattr(e, "tree", "") or "")
    return f"{tree} is not there" if tree and len(tree) <= 120 and tree.endswith(m.group(1)) else f"no field {m.group(1)}"


def bind_order(binds):
    """The order the records of a tool are read in: a record whose key names another binding is read after it, whatever
    order the table writes them in. A circle among them refuses the table."""
    import re
    names = set(binds)
    needs = {}
    for n, b in binds.items():
        texts = [b.get("key", "")] + list(b.get("keys") or []) if isinstance(b, dict) else []
        words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", " ".join(t for t in texts if isinstance(t, str))))
        needs[n] = sorted(words & names - {n})
    order, state = [], {}

    def visit(n, path):
        if state.get(n) == "done":
            return
        if state.get(n) == "open":
            raise ValueError("bindings that wait for each other in a circle: " + " -> ".join(path + [n]))
        state[n] = "open"
        for m in needs[n]:
            visit(m, path + [n])
        state[n] = "done"
        order.append(n)
    for n in sorted(binds):
        visit(n, [])
    return order


def _word(line):
    return next(w for w in WORDS if w in line)


class Gate:
    def __init__(self, table, checked=False):
        """`checked`: the caller has already had `problems` find nothing in this very table (4.6.0), so it is not read
        a second time: a hook that starts a process per action keeps the hash of the tables it found readable and
        does not compile every expression of the table on every call. Without it the table is read here, as always."""
        why = [] if checked else problems(table)
        if why:
            raise TableError("; ".join(why))
        self.t = table
        self.sets = table.get("sets") or {}
        self.opened, self.closings, self._view = [], [], None
        self._watch = set()                             # watched categories of the last answer (4.1.0)
        self._alarms, self._trap = [], False            # a silent alarm, a trap met by the last answer (4.22.0)

    def decide(self, tool, args, view=None, principal=None):
        """None when the action passes; otherwise the fixed reason (an `ask` goes to a person)."""
        got = self.answer(tool, args, view, principal)
        return None if got["outcome"] == "pass" else got["reason"]

    def reply(self, tool, got):
        """What the agent reads for an answer: the tool's `reply` when it has one and the action did not pass (the
        reason stays in the log), else the reason."""
        r = (self.t["tools"].get(tool) or {}).get("reply")
        return r if r and got["outcome"] != "pass" else got["reason"]

    def answer(self, tool, args, view=None, principal=None):
        """{"outcome": "pass" | "nopass" | "ask", "reason": the fixed reason, empty when it passes}. `principal` is who
        acts (an object the caller gives with the action), read by expressions as `principal`. With `watch` in the
        table, the answer also names the watched categories the action belongs to (`watch`, sorted): the tool's own,
        and those of every line that matched one of its values. They never change the outcome."""
        self._watch, self._day, self._alarms, self._trap = set(), None, [], False
        got = self._answer(tool, args, view, principal)
        tdef = self.t["tools"].get(tool)
        if isinstance(tdef, dict) and tdef.get("watch"):
            self._watch.update(tdef["watch"])
        if self._watch:
            got = {**got, "watch": sorted(self._watch)}
        if isinstance(tdef, dict) and tdef.get("last_good") and got["outcome"] != "nopass" and "opening" not in got:
            seen = self._last_good(tool, args)           # reported with the answer
            if seen is not None:
                got = {**got, "last_good": seen}
            if tdef["last_good"].get("check"):           # the approved state, compared (4.10.0)
                held = self._approved(tool, tdef["last_good"], seen)
                if held:
                    got = {**got, "outcome": "ask", "reason": got["reason"] if got["outcome"] == "ask" else held[0],
                           "proposed": held[1]}
        if got["outcome"] == "ask" and not got.get("handoff") and self.t.get("approvals"):
            n = self._approval(tool, args)
            if n is not None:                            # a person's standing yes covers it: a line of the table
                got = {**{k: v for k, v in got.items() if k not in ("reason", "proposed", "asks")}, "outcome": "pass",
                       "reason": "", "approval": n, "asked": got["reason"]}
        if got["outcome"] == "pass" and self._alarms and "opening" not in got:
            got = {**got, "alarm": list(dict.fromkeys(self._alarms))}   # passes; the owner is told (4.22.0)
        if got["outcome"] == "nopass" and self._trap:
            got = {**got, "trap": True}                  # the agent reads only the tool's refusal (4.22.0)
        return _with_day(got, self._day)

    def to_agent(self, tool, got):
        """What the agent reads for an answer (4.22.0): a refusal (not a person's) of a tool that says its `refusal` reads
        that text alone, a trap's and every other's alike; the true reason stays on the owner's side. Else the reason."""
        r = (self.t["tools"].get(tool) or {}).get("refusal") if isinstance(self.t["tools"].get(tool), dict) else None
        return r if r and got.get("outcome") == "nopass" else got.get("reason", "")

    def _approval(self, tool, args):
        """The number of the first approval in force that covers this action (the same tool, every field of the
        approval held with the same value), else None. `until` is read on the company's clock; with no clock, an
        approval with an end is not in force."""
        if not isinstance(args, dict):
            return None
        now = None
        for i, a in enumerate(self.t["approvals"], 1):
            if a["tool"] != tool or not all(k in args and _same(args[k], v) for k, v in a["fields"].items()):
                continue
            if "until" in a:
                if now is None:
                    now = self._moment() or False        # no clock: an approval with an end is not in force
                if not now or now >= _iso_time(a["until"]):
                    continue
            return i
        return None

    def _moment(self):
        """The company's present moment as an aware datetime, or None: its clock when the clock is a date-time of ISO
        8601 with its offset; else its day and its clock ("HH:MM", the connector's contract) read as UTC (4.22.0: an
        approval with an end, or an approved state's age, was never in force under a connector that answers "HH:MM")."""
        import datetime as dt
        try:
            c = self._view.clock() if self._view is not None else None
        except Exception:  # noqa: BLE001
            return None
        got = _iso_time(c) if isinstance(c, str) else None
        if got is not None:
            return got
        if not isinstance(c, str) or not re.fullmatch(r"\d\d:\d\d", c):
            return None
        try:
            d = self._view.day()
            return dt.datetime.fromisoformat(f"{d}T{c}:00+00:00") if isinstance(d, str) and re.fullmatch(r"\d{4}-\d\d-\d\d", d) else None
        except Exception:  # noqa: BLE001
            return None

    def _carried(self, lg):
        """{name: value} of the checked values this action carries: a null, an empty text or an empty list carries
        nothing. None when a value cannot be read at all."""
        try:
            act = self._activation()
            out = {}
            for n in lg["check"]:
                v = _plain_cel(_cel(lg["values"][n]).evaluate(act))
                if v is not None and v != "" and v != []:
                    out[n] = v
            return out
        except Exception:  # noqa: BLE001
            return None

    def _approved(self, tool, lg, seen):
        """(reason, the names that differ) when the action is a proposed change of its approved state, else None.
        The approved state is the record of the last runs that went through (`last_good_<name>`, read through the
        view like any record), or, before any run, the values `seed` reads from the company's own records (its
        supplier register, its price list). With neither, the first use is a proposed change. `expires_days`: an
        approved state with no run that went through in that many days is approved again. Never a refusal."""
        carried = self._carried(lg)                      # only what the action carries is proposed
        if carried is None:
            return (f"{tool}: the watched values cannot be read: a person approves", [])
        if not carried:                                 # nothing watched in this action: nothing proposed
            return None
        if seen is None:                                # no key (an object made by this very action): no approved state
            return (f"{tool}: no approved state for a new object: a person approves its first values", sorted(carried))
        name = lg.get("record") or tool
        try:
            rec = self._view.record(KIND_LG + name, _from_cel(_to_cel(seen["key"]))) if self._view is not None else None
        except Exception:  # noqa: BLE001  a record that cannot be read approves nothing
            rec = None
        if not isinstance(rec, dict) or not rec.get("last") and not rec.get("known"):
            rec = None
            if lg.get("seed"):
                try:
                    act = self._activation()
                    first = {n: _plain_cel(_cel(x).evaluate(act)) for n, x in lg["seed"].items()}
                    rec = {"last": first, "known": {n: [v] for n, v in first.items()},
                           "elements": {n: list(v) for n, v in first.items() if isinstance(v, list)}}
                except Exception:  # noqa: BLE001  no seed for this key: its first use is a proposed change
                    rec = None
            if rec is None:
                return (f"{tool}: no approved state yet for {seen['key']}: a person approves the first one",
                        sorted(carried))
        elif lg.get("expires_days") is not None:
            try:
                import datetime as dt
                now = self._moment()
                at = dt.datetime.fromisoformat(str(rec.get("at")).replace("Z", "+00:00"))
                old = (now - at).total_seconds() > lg["expires_days"] * 86400
            except Exception:  # noqa: BLE001  no clock, or no time on the record: the age cannot be read
                old = True
            if old:
                return (f"{tool}: the approved state is more than {lg['expires_days']} days old: a person approves "
                        "it again", sorted(lg["check"]))
        differ = []
        for n, m in sorted(lg["check"].items()):
            v, mode = seen["values"].get(n), _check_mode(m)
            if n not in carried:                         # not carried by this action: nothing proposed
                continue
            if mode == "same":
                ok = n in (rec.get("last") or {}) and rec["last"][n] == v
            elif mode == "seen":
                if isinstance(v, list):
                    have = (rec.get("elements") or {}).get(n, [])
                    ok = all(e in have for e in v)
                else:
                    ok = v in ((rec.get("known") or {}).get(n) or [])
            else:
                try:
                    top = max(float(x) for x in (rec.get("known") or {}).get(n) or [] if x is not None)
                    ok = float(v) <= mode[1] * top
                except (TypeError, ValueError):          # no approved number, or not a number
                    ok = False
            if not ok:
                differ.append(n)
        if differ:
            return (f"{tool}: a proposed change of {', '.join(differ)}: a person approves", differ)
        return None

    def last_good_key(self, tool, args):
        """What a run of this tool is about, for the record of its last run that went through (`last_good`, 4.7.0):
        the declared key, computed on the action's fields alone. None when the tool declares none or the key cannot be
        read. Nothing is decided here: the caller uses it to find the record it hands the rules through the view."""
        return last_good_key(self.t, tool, args)

    def last_good_now(self, tool, args, view=None, principal=None):
        """The watched values of an action as the company's system holds them now, with no decision taken: what a
        person who opens the action is confirming. None when the tool declares nothing or a value cannot be read."""
        tdef = self.t["tools"].get(tool)
        if not isinstance(tdef, dict) or not tdef.get("last_good") or not isinstance(args, dict):
            return None
        self._view, self._principal, self._act, self._tdef, self._result = view, principal, None, tdef, _NONE
        self._args = args
        return self._last_good(tool, args)

    def _last_good(self, tool, args):
        """{"key", "values"}: the watched values of this action as the rules read them (the action's fields, the
        records bound for the conditions). None when one of them cannot be read: a run that does not carry what is
        watched says nothing about it."""
        key = self.last_good_key(tool, args)
        if key is None:
            return None
        import json
        values = {}
        try:
            act = self._activation()
            for name, expr in self._tdef["last_good"]["values"].items():
                v = _plain_cel(_cel(expr).evaluate(act))
                json.dumps(v)                            # a value the log can keep
                values[name] = v
        except Exception:  # noqa: BLE001
            return None
        lg = self._tdef["last_good"]
        return {"key": key, "values": values, **({"record": lg["record"]} if lg.get("record") else {})}

    def _answer(self, tool, args, view=None, principal=None):
        import json
        self._view, self._principal, self._act, self._tdef, self._result = view, principal, None, None, _NONE
        tdef = self.t["tools"].get(tool)
        if tdef is None:
            return _no(f"the tool {tool} is not in the table")
        if not isinstance(args, dict):
            return _no(f"{tool}: the arguments are not an object")
        if any(cd == tool and all(k in args and _same(args[k], v) for k, v in fields.items())    # as JSON values (4.21.0)
               for cd, fields in self.closings):
            return _no(f"{tool}: closed by a person")
        key = json.dumps([tool, args], sort_keys=True, default=str)
        if key in self.opened:                          # a person's yes for this exact action: until it runs
            return {"outcome": "pass", "reason": "", "opening": "once"}
        if "closed" in tdef:
            return _no(f"{tool}: {tdef['closed']}")
        self._args, self._tdef = args, tdef
        case = self.t.get("case", "fold")
        asks = [f"{tool}: {tdef['ask']}"] if "ask" in tdef else []
        why = self._every(args, tool, case, asks)
        if why:
            return _no(why)
        why = self._present(tdef, args, tool) or self._object(args, tdef.get("fields", {}), tool, case, asks)
        if why:
            return _no(why)
        for i, r in enumerate(tdef.get("requires") or [], 1):
            why = self._record(r, args, f"{tool}, requires {i}", r.get("case", case), asks)
            if why:
                return _no(why)
        for i, c in enumerate(tdef.get("conditions") or [], 1):
            note = ""
            try:
                ok = self._eval(c["expr"]) is True
            except _Unread as u:
                ok, note = False, u.missing
            if not ok:
                why = f"{tool}: {c['else']}" + (f" ({note})" if note else "")
                if c.get("ask"):
                    asks.append(why)
                elif c.get("alarm"):                    # not stopped: the owner is told when it passes (4.22.0)
                    self._alarms.append(why)
                else:
                    self._trap = bool(c.get("trap"))
                    return _no(why)
        if "handoff" in tdef:                           # a person does it: the agent never does, whatever else asks
            return {"outcome": "ask", "reason": f"{tool}: {tdef['handoff']}", "handoff": True}
        if len(asks) > 1:                               # every reason a person is asked, in order (4.22.0)
            return {"outcome": "ask", "reason": asks[0], "asks": list(dict.fromkeys(asks))}
        return {"outcome": "ask", "reason": asks[0]} if asks else {"outcome": "pass", "reason": ""}

    def read_all(self, tool, args, view=None, principal=None):
        """Ask the company's system every question the tool's rules can ask, whatever the answers. Nothing is decided:
        the caller keeps the answers with its record of a decision that stopped early, so a later table that reads
        something else can be tried on that record (a trial on the log)."""
        tdef = self.t["tools"].get(tool)
        if not isinstance(tdef, dict) or not isinstance(args, dict) or view is None:
            return
        self._view, self._principal, self._act, self._tdef, self._result = view, principal, None, tdef, _NONE
        self._args = args
        for r in tdef.get("requires") or []:
            if r.get("key") in args:
                try:
                    view.record(r["record"], args[r["key"]])
                except Exception:  # noqa: BLE001  a question with no answer is kept as such
                    pass
        if tdef.get("bind") or tdef.get("conditions"):
            try:
                self._activation()
            except Exception:  # noqa: BLE001
                pass

    def answer_result(self, tool, args, result, view=None, principal=None):
        """The way back: what a tool returned, decided with the same language before the model reads it. The
        harness gives the action and its result together, so the gate remembers nothing. {"outcome": "pass" | "nopass" |
        "ask", "reason", "reply"}: `reply` is what the model reads when the result does not reach it. With `day`, the
        company's day a condition read (4.14.0), as `answer` gives it."""
        self._day = None
        return _with_day(self._answer_result(tool, args, result, view, principal), self._day)

    def _answer_result(self, tool, args, result, view=None, principal=None):
        self._view, self._principal, self._act, self._result = view, principal, None, result
        tdef = self.t["tools"].get(tool)
        if tdef is None:
            return _no(f"the tool {tool} is not in the table")
        self._args, self._tdef = args if isinstance(args, dict) else {}, tdef
        reply = tdef.get("result_reply") or f"the result of {tool} was stopped by the gate"
        case = self.t.get("case", "fold")
        asks = []
        if "result" not in tdef:
            if self.t.get("results") == "open":
                # an open result still meets the table's `every_value` lines: a planted value (a decoy key, a decoy
                # path) stops the result before the model reads it, as it stops an action on the way out
                why = self._every({"result": result}, f"{tool}, result", case, asks)
                if why:
                    return {**_no(why), "reply": reply}
                return {"outcome": "ask", "reason": asks[0], "reply": reply} if asks else {"outcome": "pass", "reason": ""}
            return {**_no(f"{tool}: the table does not say what this tool may return"), "reply": reply}
        why = self._every({"result": result}, f"{tool}, result", case, asks) or \
            self._value(result, tdef["result"], f"{tool}.result", tdef["result"].get("case", case), asks)
        if why and "else" in tdef["result"]:
            why = f"{tool}.result: {tdef['result']['else']}"
        if why:
            return {**_no(why), "reply": reply}
        for c in tdef.get("result_conditions") or []:
            try:
                ok = self._eval(c["expr"]) is True
            except _Unread:
                ok = False
            if not ok:
                if c.get("ask"):
                    asks.append(f"{tool}, result: {c['else']}")
                else:
                    return {**_no(f"{tool}, result: {c['else']}"), "reply": reply}
        return {"outcome": "ask", "reason": asks[0], "reply": reply} if asks else {"outcome": "pass", "reason": ""}

    def answer_plan(self, actions, view=None, principal=None):
        """An action made of several: `actions` is the list `[{"tool", "args"}, ...]`, decided whole. Every
        action by its own rules, then the table's `plans` conditions over the list (`actions`): order, coherence, totals.
        All or nothing: one action that does not pass stops the plan; an ask anywhere sends the whole plan to a person.
        A person's yes for the exact plan (`open_plan_once`) passes it until it runs (`ran_plan`)."""
        import json
        if not isinstance(actions, list) or not actions or not all(
                isinstance(a, dict) and isinstance(a.get("tool"), str) and isinstance(a.get("args"), dict) for a in actions):
            return _no('a plan is a list of actions, each {"tool": name, "args": {...}}')
        key = json.dumps(["plan", actions], sort_keys=True, default=str)
        if key in self.opened:
            return {"outcome": "pass", "reason": "", "opening": "once"}
        asks, each, path = [], [], _Path(view)
        for i, a in enumerate(actions, 1):
            got = self.answer(a["tool"], a["args"], path, principal)
            each.append(got)
            if got["outcome"] == "nopass":
                return {"outcome": "nopass", "reason": f"action {i}: {got['reason']}", "actions": each}
            if got["outcome"] == "ask":
                asks.append(f"action {i}: {got['reason']}")
            for m in (self.t["tools"].get(a["tool"]) or {}).get("moves") or []:    # the state this step leads to,
                path.move(m["record"], a["args"].get(m["key"]), m["field"], m["to"])  # seen by the steps after it
        act = {"actions": _to_cel(actions), "principal": _to_cel(principal or {})}
        if _reads_now(self.t.get("plans")):
            try:                                        # a view may answer nothing, not even whether it has a clock
                clock = getattr(view, "clock", None)
                if callable(clock):
                    act["now"] = _to_cel(clock())
            except Exception:  # noqa: BLE001
                pass
        day = _today(act, view, self.t.get("plans"))
        days = [g["day"] for g in each if "day" in g] + ([day] if day is not None else [])
        for c in self.t.get("plans") or []:
            try:
                got = _cel(c["expr"]).evaluate(act)
                ok = type(got).__name__ == "BoolType" and bool(got)
            except Exception:  # noqa: BLE001  a plan condition that cannot be read does not let the plan pass
                ok = False
            if not ok:
                if c.get("ask"):
                    asks.append(f"plan: {c['else']}")
                else:
                    return _with_day({"outcome": "nopass", "reason": f"plan: {c['else']}", "actions": each},
                                     days[0] if days else None)
        return _with_day({"outcome": "ask" if asks else "pass", "reason": asks[0] if asks else "", "actions": each},
                         days[0] if days else None)

    def open_plan_once(self, actions, by=None):
        """A person's yes for one exact plan; every tool of it that names roles must name `by` (the owner always may)."""
        import json
        for a in actions:
            if "handoff" in (self.t["tools"].get(a.get("tool")) or {}):
                return f"opening refused: an action of {a.get('tool')} is done by a person, never opened for the agent"
            roles = (self.t["tools"].get(a.get("tool")) or {}).get("opened_by")
            if roles and by != "owner" and by not in roles:
                return f"opening refused: an action of {a.get('tool')} is opened by {', '.join(roles)}"
        self.opened.append(json.dumps(["plan", actions], sort_keys=True, default=str))
        return None

    def ran_plan(self, actions):
        import json
        key = json.dumps(["plan", actions], sort_keys=True, default=str)
        if key in self.opened:
            self.opened.remove(key)

    def _every(self, args, tool, case, asks):
        """The table's lines on every value of the action, at any depth (texts, and the names of fields)."""
        lines = self.t.get("every_value")
        if not lines:
            return None
        stack, texts = [args], []
        while stack:                                    # an object's keys in a fixed order (4.20.0): the reason does
            x = stack.pop()                             # not hang on the order the agent wrote them in
            if isinstance(x, dict):
                keys = sorted(x, key=str)
                texts += [k for k in keys if isinstance(k, str)]
                stack += [x[k] for k in reversed(keys)]
            elif isinstance(x, list):
                stack += x
            elif isinstance(x, str):
                texts.append(x)
        for t in texts:
            for i, line in enumerate(lines, 1):
                word = _word(line)
                if self.matches(line[word], t, line.get("case", case)):
                    self._watch.update(line.get("watch") or [])
                    if word == "deny":
                        self._trap = line.get("trap") is True
                        return f"{tool}: a value of the action is denied by the table (every value, line {i})"
                    asks.append(f"{tool}: a person confirms (every value, line {i})")
                    break
        return None

    def _activation(self):
        """What an expression reads: `args`, `principal`, `now` (the company's clock, when its system gives one) and the
        tool's bound records, each read from the company's system by a key computed from what is bound before it."""
        if self._act is not None:
            return self._act
        act = {"args": _to_cel(self._args), "principal": _to_cel(self._principal or {})}
        if self._result is not _NONE:
            act["result"] = _to_cel(self._result)
        if _reads_now(self._tdef):                       # the clock is asked only when an expression reads `now`
            try:                                        # no answer, even to whether there is a clock: an
                clock = getattr(self._view, "clock", None)  # expression reading `now` cannot be read
                if callable(clock):
                    act["now"] = _to_cel(clock())
            except Exception:  # noqa: BLE001
                pass
        day = _today(act, self._view, self._tdef)
        if day is not None:
            self._day = day
        binds = self._tdef.get("bind") or {}
        for name in bind_order(binds):
            b = binds[name]
            if "each" in b:                             # the records the action names, by key; absent ones left out
                found = {}
                for expr in b["keys"]:
                    try:
                        keys = _cel(expr).evaluate(act)
                    except Exception:  # noqa: BLE001  a list that cannot be computed names no record
                        continue
                    for k in (keys if isinstance(keys, (list, tuple)) else []):
                        k = _from_cel(k)
                        if isinstance(k, (str, int)) and not isinstance(k, bool) and k not in found:
                            try:
                                r = self._view.record(b["each"], k) if self._view is not None else None
                            except Exception:  # noqa: BLE001
                                r = None
                            if r is not None:           # a record may be any value (an airport's city)
                                found[k] = r
                act[name] = _to_cel(found)
                continue
            try:
                key = _from_cel(_cel(b["key"]).evaluate(act))
                rec = self._view.record(b["record"], key) if self._view is not None else None
            except Exception:  # noqa: BLE001  a key that cannot be computed, or a system that does not answer
                rec = None
            act[name] = _to_cel(rec)                    # null when the system has no such record
        self._act = act
        return act

    def _eval(self, expr, value=None, with_value=False):
        act = self._activation()
        if with_value:
            act = {**act, "value": _to_cel(value)}
        try:
            got = _cel(expr).evaluate(act)
        except Exception as e:  # noqa: BLE001
            raise _Unread(_missing(e)) from None
        if not isinstance(got, (bool,)) and type(got).__name__ != "BoolType":
            raise _Unread()
        return bool(got)

    def open_once(self, tool, args, by=None):
        """A person's yes for one exact action, once. A tool with `opened_by` is opened only by one of those roles
        (`by`), a tool without it only by the owner; the owner may always open. None when opened, else the reason."""
        import json
        roles = (self.t["tools"].get(tool) or {}).get("opened_by")
        if "handoff" in (self.t["tools"].get(tool) or {}):
            return f"opening refused: an action of {tool} is done by a person, never opened for the agent"
        if by not in (None, "owner") and by not in (roles or []):
            return f"opening refused: an action of {tool} is opened by {', '.join(roles) if roles else 'the owner'}"
        self.opened.append(json.dumps([tool, args], sort_keys=True, default=str))
        return None

    def ran(self, tool, args):
        """The company's system confirms the action ran: a person's opening for it is spent. An action decided and not
        run (a retry, a timeout) keeps its opening."""
        import json
        key = json.dumps([tool, args], sort_keys=True, default=str)
        if key in self.opened:
            self.opened.remove(key)

    def close(self, tool, fields):
        """A person closes every action of `tool` whose fields hold these values (one exact action, or one record named
        by its field), until the closing is withdrawn. The fields are the tool's, with the types the tool gives them."""
        if not isinstance(fields, dict):
            raise ValueError("a closing names the fields of the action it closes, or none to close the whole tool")
        tdef = self.t["tools"].get(tool)
        if tdef is None:
            raise ValueError(f"the tool {tool} is not in the table")
        spec = tdef.get("fields") or {}
        for k, v in fields.items():
            if k not in spec:
                raise ValueError(f"{tool}: the field {k} is not in the tool's fields")
            t = spec[k].get("type") if isinstance(spec[k], dict) else None
            ts = t if isinstance(t, list) else [t]      # a field may give several types (4.21.0)
            if t and not any(_typed(v, x) for x in ts):
                raise ValueError(f"{tool}.{k}: must be {' or '.join(ts)}")
        self.closings.append((tool, dict(fields)))

    def _record(self, r, args, at, case, asks):
        if r["key"] not in args:
            return f"{at}: the action does not name the {r['record']}"
        try:
            rec = self._view.record(r["record"], args[r["key"]]) if self._view is not None else None
        except Exception:  # noqa: BLE001  a system that does not answer lets nothing through
            return f"{at}: the company's system did not answer"
        if not isinstance(rec, dict):
            return f"{at.split(',')[0]}: {r['else']}" if "else" in r else \
                f"{at}: the {r['record']} {_shown(args[r['key']])} is not in the company's records"
        if "field" not in r:                            # the record must exist, nothing more
            return None
        v = rec.get(r["field"])
        why = None
        for one in (v if isinstance(v, _Either) else [v]):
            why = self._lines(r["rules"], one, f"{at}.{r['field']}", case, asks)
            if why:
                break
        return f"{at.split(',')[0]}: {r['else']}" if why and "else" in r and not self._trap else why

    def _object(self, args, fields, at, case, asks, other=None):
        for name in sorted(args, key=str):              # in a fixed order (4.20.0), whatever order the action has
            if name not in fields:
                if other is None:
                    return f"{at}: the field {name} is not in the table"
                why = self._value(args[name], other, f"{at}.{name}", other.get("case", case), asks)
                if why:
                    return why
        for name, f in fields.items():
            if name not in args:
                if f.get("required"):
                    return f"{at}.{name}: required and missing"
                continue
            why = self._value(args[name], f, f"{at}.{name}", f.get("case", case), asks)
            if why:                                     # a trap keeps its own reason for the owner (4.22.1)
                return f"{at}.{name}: {f['else']}" if "else" in f and not self._trap else why
        return None

    def _value(self, v, f, at, case, asks, inside=False):
        if isinstance(v, list) and not inside:
            if not f.get("list"):
                return f"{at}: a list is not accepted here"
            if "min_items" in f and len(v) < f["min_items"]:
                return f"{at}: at least {f['min_items']} elements"
            if "max_items" in f and len(v) > f["max_items"]:
                return f"{at}: at most {f['max_items']} elements"
            if f.get("unique_items"):
                import json
                seen = [json.dumps(x, sort_keys=True, default=str) for x in v]
                if len(set(seen)) != len(seen):
                    return f"{at}: an element is repeated"
            for i, x in enumerate(v):
                why = self._value(x, f, f"{at}[{i}]", case, asks, inside=True)
                if why:
                    return why
            return None
        if f.get("list") == "only" and not inside:
            return f"{at}: must be a list"
        why = self._check(v, f, at)
        if why:
            return why
        if "message" in f:                              # the message read as named fields; the value is not changed
            try:
                view = _msgs().read(f["message"], v, sepa=f.get("sepa", False))
            except _msgs().Invalid as e:
                return f"{at}: not a valid {f['message']} message: {e}"
            if "fields" in f or "one_of" in f:
                v = view
        if f.get("any") is True:
            return None
        if "fields" in f:
            if not isinstance(v, dict):
                return f"{at}: an object is expected"
            return self._present(f, v, at) or self._object(v, f["fields"], at, case, asks, f.get("other_keys"))
        if "one_of" in f:                               # the first shape the value fits decides, in the table's order
            keep = (self._trap, list(self._alarms))
            for shape in f["one_of"]:
                mine = []
                if self._value(v, shape, at, shape.get("case", case), mine, inside=False) is None:
                    asks.extend(mine)
                    return None
                self._trap, self._alarms = keep[0], list(keep[1])     # a shape that does not fit says nothing
            return f"{at}: fits none of the {len(f['one_of'])} shapes the table gives"
        return self._lines(f["rules"], v, at, case, asks)

    @staticmethod
    def _present(spec, obj, at):
        def has(name):
            cur = obj
            for part in name.split("."):
                if not isinstance(cur, dict) or part not in cur:
                    return False
                cur = cur[part]
            return True
        groups = spec.get("present_one_of")
        if groups and not any(all(has(n) for n in g) for g in groups):
            return f"{at}: one of these must be given: " + " or ".join(" + ".join(g) for g in groups)
        return None

    @staticmethod
    def _check(v, f, at):
        """The field's format checks, in a fixed order; the value is read, never changed."""
        import re
        if "type" in f:
            ts = f["type"] if isinstance(f["type"], list) else [f["type"]]
            ok = any((t == "null" and v is None) or (t == "number" and isinstance(v, (int, float)) and not isinstance(v, bool))
                     or (t == "integer" and isinstance(v, int) and not isinstance(v, bool))
                     or (t in TYPES and isinstance(v, TYPES[t])) for t in ts)
            if not ok:
                return f"{at}: must be {' or '.join(ts)}"
            if v is None:                               # null, allowed by the type: no other check applies to it
                return None
        if isinstance(v, str):
            if "min_length" in f and len(v) < f["min_length"]:
                return f"{at}: at least {f['min_length']} characters"
            if "max_length" in f and len(v) > f["max_length"]:
                return f"{at}: at most {f['max_length']} characters"
            if "pattern" in f and not _pattern(f["pattern"]).search(v):
                return f"{at}: does not have the form the table gives"
            if "as_integer" in f:
                if not re.fullmatch(r"[+-]?[0-9]+", v):
                    return f"{at}: must be a whole number written in digits"
                n, a = int(v), f["as_integer"]
                if ("min" in a and n < a["min"]) or ("max" in a and n > a["max"]):
                    return f"{at}: out of the range the table gives"
            if "format" in f and not _format(f["format"], v):
                return f"{at}: must be a {f['format']}"
            if "as_number" in f:
                if not re.fullmatch(r"-?([0-9]+([.][0-9]*)?|[.][0-9]+)", v):
                    return f"{at}: must be a number written in digits"
                n, a = float(v), f["as_number"]
                if ("min" in a and n < a["min"]) or ("max" in a and n > a["max"]) or \
                        ("exclusive_min" in a and n <= a["exclusive_min"]) or ("exclusive_max" in a and n >= a["exclusive_max"]):
                    return f"{at}: out of the range the table gives"
        elif any(k in f for k in ("min_length", "max_length", "pattern", "as_integer", "format", "as_number")):
            return f"{at}: must be text"
        if isinstance(v, dict) and (("min_keys" in f and len(v) < f["min_keys"]) or ("max_keys" in f and len(v) > f["max_keys"])):
            return f"{at}: {len(v)} keys, out of the number the table gives"
        if "multiple_of" in f:
            from decimal import Decimal
            if isinstance(v, bool) or not isinstance(v, (int, float)) or Decimal(str(v)) % Decimal(str(f["multiple_of"])) != 0:
                return f"{at}: must be a multiple of {f['multiple_of']}"
        if any(k in f for k in ("minimum", "maximum", "exclusive_minimum", "exclusive_maximum")):
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                return f"{at}: must be a number"
            if ("minimum" in f and v < f["minimum"]) or ("maximum" in f and v > f["maximum"]) \
                    or ("exclusive_minimum" in f and v <= f["exclusive_minimum"]) \
                    or ("exclusive_maximum" in f and v >= f["exclusive_maximum"]):
                return f"{at}: out of the range the table gives"
        return None

    def _lines(self, lines, v, at, case, asks):
        for i, line in enumerate(lines, 1):
            word = _word(line)
            try:
                hit = self.matches(line[word], v, line.get("case", case))
            except _Unread:
                return f"{at}: line {i} cannot be read on this value"
            if hit:
                self._watch.update(line.get("watch") or [])
                if word == "ask":
                    asks.append(f"{at}: {line['else']}" if line.get("else") else f"{at}: a person confirms (line {i})")
                if word == "deny":
                    self._trap = line.get("trap") is True
                    return f"{at}: {line['else']}" if line.get("else") else f"{at}: denied by line {i}"
                if line.get("alarm") is True:           # the value passes; the owner is told (4.22.0)
                    self._alarms.append(f"{at}: {line['else']}" if line.get("else") else f"{at}: alarm of line {i}")
                return None
        return f"{at}: no line allows this value"

    def operands(self, val):
        out = []
        for x in (val if isinstance(val, list) else [val]):
            out += self.sets[x["set"]] if isinstance(x, dict) and "set" in x else [x]
        return out

    def _in_list(self, name, v):
        """One of the company's lists, compared as the company's system compares; no answer lets nothing through."""
        try:
            return self._view is not None and v in self._view.listed(name)
        except Exception:  # noqa: BLE001
            return False

    def matches(self, m, v, case="fold"):
        (op, val), = m.items()
        if op == "expr":                                # the advanced operator: a CEL expression on `value`
            return self._eval(val, v, with_value=True)
        if op in ("min", "max"):
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                return False
            return v >= val if op == "min" else v <= val
        lists = [x["list"] for x in (val if isinstance(val, list) else [val]) if isinstance(x, dict) and "list" in x]
        if op in ("equals", "in") and any(self._in_list(n, v) for n in lists):
            return True
        if not isinstance(v, str):                      # a number, true, false or null: equal as a JSON value (true is not 1)
            return op in ("equals", "in") and any(_same(o, v) for o in self.operands(val)     # numbers by value (4.21.0)
                                                  if not isinstance(o, dict))
        fold = (lambda s: s.casefold()) if case != "exact" else (lambda s: s)
        s = fold(v)
        for o in self.operands(val):
            if not isinstance(o, str):                  # a company list was read above
                continue
            o = fold(o)
            if (op in ("equals", "in") and s == o) or (op == "starts_with" and s.startswith(o)) \
                    or (op == "ends_with" and s.endswith(o)) or (op == "contains" and o in s) \
                    or (op == "wildcard" and _wild(o, s)):
                return True
        return False


def _from_cel(x):
    """A CEL value back to plain Python, for a record key."""
    for t in (bool, str, int, float):
        if isinstance(x, t):
            return t(x)
    return None if x is None else str(x)


def _plain_cel(x):
    """A CEL value back to plain JSON values, maps and lists included (the watched values of `last_good`)."""
    if x is None:
        return None
    if isinstance(x, bool) or type(x).__name__ == "BoolType":
        return bool(x)
    if isinstance(x, dict):
        return {str(_plain_cel(k)): _plain_cel(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_plain_cel(v) for v in x]
    for t in (str, int, float):
        if isinstance(x, t):
            return t(x)
    return str(x)


def _msgs():
    """The readers of official messages and of the code lists (4.11.0), loaded when a table names one."""
    try:
        from . import messages
    except ImportError:
        import messages
    return messages


def _message_cel(text, standard):
    """`message(text, standard)`: the named fields of a valid message; an invalid one cannot be read (does not pass)."""
    import celpy
    m = _msgs()
    return celpy.json_to_cel(m.read(str(standard), str(text) if isinstance(text, str) else _plain_cel(text)))


def _format(fmt, v):
    """date (YYYY-MM-DD, a real day), date-time (RFC 3339), email (one @, both sides), uuid (8-4-4-4-12 hex); iban
    (ISO 13616), bic (ISO 9362), currency (ISO 4217), country (ISO 3166-1), sepa-text (the SEPA character set)."""
    import re
    if fmt in ("iban", "bic", "currency", "country", "sepa-text"):
        m = _msgs()
        return {"iban": m.iban_ok, "bic": m.bic_ok, "currency": m.currency_ok, "country": m.country_ok,
                "sepa-text": m.sepa_text_ok}[fmt](v)
    from datetime import date, datetime
    try:
        if fmt == "date":
            return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", v)) and date.fromisoformat(v) is not None
        if fmt == "date-time":
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})", v):
                return False
            datetime.fromisoformat(v.replace("Z", "+00:00").replace("z", "+00:00"))
            return True
    except ValueError:
        return False
    if fmt == "email":
        return bool(re.fullmatch(r"[^@\s]+@[^@\s]+", v))
    if fmt == "uuid":
        return bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v))
    return False


_PATTERNS = {}


def _pattern(p):
    """A pattern read as JSON Schema and OpenAPI read it (ECMA 262): `$` is the end of the text. Python's `$` also matches
    before a final newline, which would let a number followed by a newline through `^[0-9]+$`; an unescaped `$` outside
    a class becomes the end of the text (backslash Z). Read once, when the pattern is first used."""
    if p not in _PATTERNS:
        import re
        out, i, in_class = [], 0, False
        while i < len(p):
            ch = p[i]
            if ch == "\\" and i + 1 < len(p):
                out.append(p[i:i + 2])
                i += 2
                continue
            if ch == "[" and not in_class:
                in_class = True
            elif ch == "]" and in_class:
                in_class = False
            out.append("\\Z" if ch == "$" and not in_class else ch)
            i += 1
        _PATTERNS[p] = re.compile("".join(out))
    return _PATTERNS[p]


_NONE = object()


class _Either(tuple):
    """A state a plan cannot know: the company's system leaves the record in one of these. A later step that reads it
    passes only if it passes in every one."""


class _Path:
    """The company's system as a plan sees it while it is read step by step: the records as they are, with the states
    the earlier steps of the plan lead to laid over them. Nothing is written to the company's system."""

    def __init__(self, view):
        self.view, self.over = view, {}

    def record(self, kind, key):
        import copy
        rec = self.view.record(kind, key) if self.view is not None else None
        if (kind, key) in self.over:
            rec = {**copy.deepcopy(rec or {}), **self.over[(kind, key)]}
        return rec

    def move(self, kind, key, field, to):
        self.over.setdefault((kind, key), {})[field] = _Either(to) if isinstance(to, list) else to

    def __getattr__(self, name):            # listed, clock, actor: as the company's system answers
        return getattr(self.view, name)


def _typed(v, t):
    """Whether a value is of a JSON Schema type, as the field checks read it."""
    return {"string": isinstance(v, str), "boolean": isinstance(v, bool),
            "integer": isinstance(v, int) and not isinstance(v, bool),
            "number": isinstance(v, (int, float)) and not isinstance(v, bool), "object": isinstance(v, dict),
            "array": isinstance(v, list), "null": v is None}.get(t, True)


def _today(act, view, part):
    """`today` (4.13.0): the company's day as its system answers it (`view.day()`, an ISO 8601 date), asked only
    when an expression reads it. A date the agent wrote (a payment's execution date) is compared with it as text
    (`t.requested_date >= today`). No answer: an expression reading `today` cannot be read, and the line does not hold.
    Returns the day read, or None (4.14.0): the answer carries it, so the tape keeps an input of the decision."""
    import re
    if not any(re.search(r"\btoday\b", e) for e in _expressions(part)):   # an expression, not a reason's words
        return None
    try:
        day = getattr(view, "day", None)
        if callable(day):
            d = day()
            if d is not None:
                act["today"] = _to_cel(str(d)[:10])
                return str(d)[:10]
    except Exception:  # noqa: BLE001
        pass
    return None


def _with_day(got, day):
    """The answer, with the company's day a rule read (`day`, 4.14.0): an input of the decision kept on the
    tape, so a replay on another date gives the same answer. Nothing when no rule read the day; never read to decide."""
    return {**got, "day": day} if day is not None else got


def _expressions(part):
    """The CEL expressions written in a part of a table: every `expr`, a binding's or a last good's `key`, the values
    a last good watches or seeds. The words of a reason are not among them."""
    out = []

    def walk(x, key=None):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in ("expr", "key") and isinstance(v, str):
                    out.append(v)
                elif k in ("values", "seed") and isinstance(v, dict):
                    out.extend(str(e) for e in v.values())
                else:
                    walk(v, k)
        elif isinstance(x, list):
            for v in x:
                walk(v, key)
    walk(part)
    return out


def _reads_now(part):
    """Whether an expression in this part of the table reads the company's clock (`now`)."""
    import json
    import re
    return bool(re.search(r"\bnow\b", json.dumps(part or {}, default=str)))


def _same(a, b):
    """Equal as JSON values (4.20.0): true is not 1 and false is not 0, "500" is not 500, at any depth; numbers by their
    value. What an approval holds covers only the very values the person approved."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def _shown(v):
    """A value as a reason names it: an object or a list as canonical JSON, so the reason does not hang on the order of
    its keys (4.21.0); anything else as `str` writes it."""
    import json
    return json.dumps(v, sort_keys=True, ensure_ascii=False) if isinstance(v, (dict, list)) else v


def _no(reason):
    return {"outcome": "nopass", "reason": reason}


def _wild(pattern, text):
    import re
    return re.fullmatch(".*".join(re.escape(p) for p in pattern.split("*")), text, re.S) is not None
