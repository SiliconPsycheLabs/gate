"""The action manager of the gate version 4: the decision taken by `gate_table.v4.engine`, the record the
tape keeps. `manager.py` is the same module under the name the service has always imported.

    rec, state = decide(table, {"tool": ..., "args": {...}}, view, state, translation)
    rec, state = ran(table, rec, view, state)        # the company's system confirmed the action ran: an opening is spent
    state = release(table, rec, state)               # it did not run: an opening it held is given back
    why, state = open_once(table, tool, args, by, view, state)
    why, state = close(table, tool, fields, by, state)
    rec = result(table, rec, value, view)            # the way back: what the tool returned, before the model reads it

The gate keeps nothing by session. The state the caller hands in is the people's openings and closings for these
rules, as JSON: `one_shot` (exact actions opened), `openers` (who opened each), `held` (an opening held by an answer
not confirmed yet), `closings`. An answer that goes to a person (`ask`) is recorded as not passing with `lock`
"person": a person opens it with `open_once`, as a locked action of today's tables.
"""
import json

from .shape import shape_key
from .v4.engine import Gate

RESERVED = ("_principal", "_target", "_definition", "_credential", "_party", "_declared")


class _Recorded:
    """The company's view, with each answer kept for the record (`reads`), in the form `view.SentView` reads back: a
    trial of a new table on the log asks the same questions and gets the same answers."""

    def __init__(self, view):
        self.v, self.reads = view, {}

    def record(self, kind, key):
        got = self.v.record(kind, key)
        self.reads.setdefault("record", {}).setdefault(kind, {})[json.dumps(key, sort_keys=True, default=str)] = \
            json.loads(json.dumps(got, default=str))           # as it was at the decision, not as it is changed later
        return got

    def listed(self, name):
        inner, reads = self.v.listed(name), self.reads

        class _In:
            def __contains__(self, x):
                got = x in inner
                reads.setdefault("listed", {}).setdefault(name, {})[json.dumps(x, sort_keys=True, default=str)] = got
                return got
        return _In()

    def clock(self):
        got = self.v.clock()
        self.reads["clock"] = got
        return got

    def day(self):
        """The company's day, kept for the record like the clock (engine 4.13.0 `today`; it was not passed on, so a
        line reading `today` never held on the hosted gate)."""
        got = self.v.day()
        self.reads["day"] = got
        return got


def _key(tool, args):
    return json.dumps([tool, args], sort_keys=True, default=str)


def _gate(table, state, checked=False):
    g = Gate(table, checked=checked)
    state = state or {}
    g.opened = list(state.get("one_shot", []))
    g.closings = [(c[0], c[1]) for c in (json.loads(x) if isinstance(x, str) else x for x in state.get("closings", []))]
    g.openers = dict(state.get("openers", {}))
    g.held = dict(state.get("held", {}))
    return g


def _state(g):
    s = {}
    if g.opened:
        s["one_shot"] = list(g.opened)
    live = {k: v for k, v in g.openers.items() if k in g.opened}
    if live:
        s["openers"] = live
    if g.held:
        s["held"] = dict(g.held)
    if g.closings:
        s["closings"] = [json.dumps([t, f], sort_keys=True) for t, f in g.closings]
    return s


def _split(args):
    """The arguments the table reads, and who acts (`_principal`); the other reserved fields are the old engine's."""
    args = args if isinstance(args, dict) else {}
    principal = args.get("_principal") if isinstance(args.get("_principal"), dict) else None
    return {k: v for k, v in args.items() if k not in RESERVED}, principal


def _tool(table, tool):
    """The tool's entry of the table, or {} when the table or the entry is not an object (a table that cannot be read
    is recorded as not passing, never as an error)."""
    tools = table.get("tools") if isinstance(table, dict) else None
    tdef = tools.get(tool) if isinstance(tools, dict) else None
    return tdef if isinstance(tdef, dict) else {}


def _revision(table):
    v = table.get("version") if isinstance(table, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _record(table, tool, args, got, state, rule=""):
    table = table if isinstance(table, dict) else {}
    shape = {"kind": "function", "door": str(tool), "fields": sorted(str(k) for k in args)}
    text = f"{tool}(" + ", ".join(f"{k}={v if isinstance(v, str) else json.dumps(v, default=str)}"
                                   for k, v in args.items()) + ")"
    outcome = "pass" if got["outcome"] == "pass" else "nopass"
    rec = {"door": tool, "args": args, "table": str(table.get("table", "")),
           "table_version": _revision(table), "opening": got.get("opening", ""),
           "opened_by": "", "gate_state": state, "outcome": outcome, "reason": got.get("reason", ""),
           "rule": rule or ("" if outcome == "pass" else _rule_of(table, tool, got)),
           "reads": {"before": {}}, "kind": "function", "operation": "", "container": "", "shape": shape,
           "shape_key": shape_key(shape), "form": f"{tool}({', '.join(shape['fields'])})", "text": text[:2000],
           "engine": "v4"}
    if got.get("watch"):                         # the watched categories the rules gave the action (4.1.0)
        rec["watch"] = list(got["watch"])
    if got["outcome"] == "ask":
        roles = _tool(table, tool).get("opened_by")
        rec["lock"] = ", ".join(roles) if roles else "person"
        rec["ask"] = True
    elif outcome == "nopass":                    # who may open it, as today's record names a lock
        roles = _tool(table, tool).get("opened_by")
        if roles:
            rec["lock"] = ", ".join(roles)
    return rec


def translate(translation, tool, args):
    """The company's tool as a tool of the table: (tool, args, None), or (None, None, the fixed reason).

    translation: {tool name: {"door": name, "fields": {tool field: table field}, "signed_by": person}}; None when the
    agent already speaks the table's own names. An unsigned tie counts as no tie. The fields the company's side sets
    (who acts, `_principal`) pass as they are."""
    if translation is None:
        return tool, args, None
    reserved = {k: args[k] for k in RESERVED if k in args}
    args = {k: v for k, v in args.items() if k not in reserved}
    row = translation.get(tool)
    if row is None:
        return None, None, "this tool is not tied to a function of the table"
    if not row.get("signed_by"):
        return None, None, "the tie of this tool to a function of the table is not signed"
    fields = row.get("fields", {})
    stray = sorted(k for k in args if k not in fields)
    if stray:
        return None, None, "field with no counterpart in the function's form: " + ", ".join(stray)
    return row["door"], {**{fields[k]: v for k, v in args.items()}, **reserved}, None


def _rule_of(table, tool, got):
    """The name of what decided, for the log: `menu` for a tool the table does not name, `<tool>:closed` for a tool the
    table closes (a person opens it), else the fixed reason itself, which names the tool, the field or the line and says
    why (one rule, one reason)."""
    why = str(got.get("reason", ""))
    if why == f"the tool {tool} is not in the table":
        return "menu"
    tdef = ((table or {}).get("tools") or {}).get(tool)
    if isinstance(tdef, dict) and "closed" in tdef and why == f"{tool}: {tdef['closed']}":
        return f"{tool}:closed"
    if isinstance(tdef, dict) and "handoff" in tdef and why == f"{tool}: {tdef['handoff']}":
        return f"{tool}:handoff"
    if isinstance(tdef, dict) and "ask" in tdef and why == f"{tool}: {tdef['ask']}":
        return f"{tool}:manual"
    if why == f"{tool}: closed by a person":
        return f"{tool}:closing"
    return why[:200]


def decide(table, action, view, state=None, translation=None, checked=False):
    """`checked`: the caller has already found this very table readable with `problems` (4.6.0), as a hook that starts
    a process per action does with the hash of its table; the table is then not read again."""
    tool, asked = str(action.get("tool", "")), action.get("args")
    asked = asked if isinstance(asked, dict) else {}
    try:
        g = _gate(table, state, checked)
        before = _state(g)
    except Exception as e:  # noqa: BLE001  a table that cannot be read lets nothing through
        why = ("the table is not a table of the gate version 4" if not isinstance(table, dict) or table.get("gate") != 4
               else f"the table could not be read: {type(e).__name__}")
        return _record(table, tool, _split(asked)[0], {"outcome": "nopass", "reason": why}, {}, "table"), dict(state or {})
    door, args, why = translate(translation, tool, asked)
    if why:
        return _record(table, tool, _split(asked)[0], {"outcome": "nopass", "reason": why}, _state(g), "translation"), _state(g)
    plain, principal = _split(args)
    if principal is None and view is not None and "principal" in json.dumps((table.get("tools") or {}).get(door) or {}):
        try:                                             # who acts, asked of the company's system when a rule reads it
            who = view.actor()
            principal = {"actor": who} if who is not None else None
        except Exception:  # noqa: BLE001  no answer: the rules that read who acts do not hold
            principal = None
    seen = _Recorded(view) if view is not None else None
    try:
        got = g.answer(door, plain, seen, principal)
    except Exception as e:  # noqa: BLE001  a table that cannot be read lets nothing through
        got = {"outcome": "nopass", "reason": f"the table could not be read: {type(e).__name__}"}
    key = _key(door, plain)
    if seen is not None and got["outcome"] != "pass":    # a decision that stopped early: every question its rules
        try:                                             # can ask is asked, so a trial of a later table can read it
            g.read_all(door, plain, seen, principal)
        except Exception:  # noqa: BLE001
            pass
    rec = _record(table, door, plain, got, None)
    if seen is not None and seen.reads:                  # what the company's system answered, where the log reads it
        rec["reads"] = {"before": dict(seen.reads)}
    if got.get("day") is not None:                       # the company's day a rule read (4.14.0): an input of
        rec["reads"] = {**rec["reads"], "day": got["day"]}   # the decision, fed back by a replay (`replayed`)
    if principal is not None:                            # who acted, as the company's side said: a trial reads it again
        rec["reads"] = {**rec["reads"], "principal": principal}
    if got.get("last_good"):                             # the watched values the rules read (4.7.0): kept with the
        rec["reads"] = {**rec["reads"], "last_good": got["last_good"]}       # answer, never read to decide
    if got.get("handoff"):                               # a person does it (4.12.0): never opened for the agent
        rec["reads"] = {**rec["reads"], "handoff": True}
        rec["handoff"] = True
    if got.get("proposed"):                              # the watched values that differ, for the person's card
        rec["reads"] = {**rec["reads"], "proposed": list(got["proposed"])}
    if got.get("alarm"):                                 # a silent alarm (4.22.0): passed, the owner is told; kept
        rec["alarm"] = list(got["alarm"])                # with the record, never in what the agent reads
        rec["reads"] = {**rec["reads"], "alarm": list(got["alarm"])}
    if got.get("trap"):                                  # a trap (4.22.0): did not pass; the agent reads the refusal
        rec["trap"] = True
        rec["reads"] = {**rec["reads"], "trap": True}
    if got.get("asks"):                                  # every reason a person is asked, in order (4.22.0)
        rec["reads"] = {**rec["reads"], "asks": list(got["asks"])}
    rec["to_agent"] = g.to_agent(door, got)              # what the agent reads: the tool's refusal, or the reason
    if got.get("approval"):                              # a person's standing yes let it through (4.12.0)
        rec["reads"] = {**rec["reads"], "approval": got["approval"], "asked": got.get("asked", "")}
        rec["rule"] = f"{door}:approval {got['approval']}"
    if got["outcome"] == "pass" and got.get("opening") == "once" and key in g.opened:
        g.opened.remove(key)                     # held by this answer until it runs or is given back
        g.held[key] = g.openers.pop(key, "owner")
        rec["opened_by"] = g.held[key]
    rec["gate_state"] = before                           # the openings as they were when it was decided: a trial
    if translation is not None:                          # decides it again in that state
        rec["tool"] = tool
    return rec, _state(g)


def replayed(reads):
    """The objects a replay of a recorded action sends (`view.SentView`): what the company's system answered at the
    decision, with the day a rule read (4.14.0) when the answers do not already hold it, so a replay on another
    date gives the same answer. A row with no day kept (decided before 4.14.0, or no rule read the day) replays as it
    did: a rule that reads the day asks for it."""
    reads = reads if isinstance(reads, dict) else {}
    before = dict(reads.get("before") or {}) if isinstance(reads.get("before"), dict) else {}
    if reads.get("day") is not None and before.get("day") is None:
        before["day"] = reads["day"]
    return before


def last_good_now(table, tool, args, view):
    """The watched values of an action as they are now (`last_good`, 4.7.0), for a person who opens it: {"key",
    "values"} or None. No decision is taken and nothing is recorded."""
    try:
        plain, principal = _split(args if isinstance(args, dict) else {})
        return _gate(table, None).last_good_now(str(tool), plain, view, principal)
    except Exception:  # noqa: BLE001  a table that cannot be read, a system that does not answer: nothing to keep
        return None


def ran(table, rec, view, state=None, result=None):
    if rec.get("outcome") != "pass":
        raise ValueError("only an action that passed can have run")
    g = _gate(table, state)
    key = _key(rec["door"], _split(rec["args"])[0])
    if rec.get("opening") == "once":
        if key not in g.held:
            raise ValueError("the opening this answer used is spent or was given back: ask again")
        g.held.pop(key)
    return rec, _state(g)


def release(table, rec, state=None):
    g = _gate(table, state)
    if rec.get("outcome") == "pass" and rec.get("opening") == "once":
        key = _key(rec["door"], _split(rec["args"])[0])
        if key in g.held:
            g.openers[key] = g.held.pop(key)
            g.opened.append(key)
    return _state(g)


def open_once(table, tool, args, by, view, state=None):
    """A person opens one exact action. An action the rules let through on their own needs no opening."""
    g = _gate(table, state)
    plain, principal = _split(args)
    try:
        if g.answer(tool, plain, view, principal)["outcome"] == "pass":      # the rules, or an opening still free
            return "the action passes already: there is nothing to open", _state(g)
    except Exception:  # noqa: BLE001  a table or a system that cannot answer: the opening is the person's call
        pass
    why = g.open_once(tool, plain, by=by)
    if why is None:
        g.openers[_key(tool, plain)] = by or "owner"
    return why, _state(g)


def close(table, tool, fields, by, state=None):
    g = _gate(table, state)
    try:
        g.close(tool, dict(fields) if isinstance(fields, dict) else fields)
    except (ValueError, TypeError) as e:
        return str(e), _state(g)
    return None, _state(g)


def result(table, rec, value, view=None):
    """The way back: what the tool of a passed action returned, decided before the model reads it."""
    plain, principal = _split(rec.get("args"))
    got = Gate(table).answer_result(rec.get("door"), plain, value, view, principal)
    return {"outcome": got["outcome"], "reason": got.get("reason", ""), "reply": got.get("reply", "")}
