"""Differential random testing of the gate engine against its Lean model.

Each case is a table, the company's answers (records, lists, clock) and a sequence of operations on one state
(decide, open, close, ran, release). The Python engine (`gate_table.manager_v4`, engine `gate_table.v4.engine`) and the
compiled Lean model (`.lake/build/bin/drt`) run the same case; every step is compared: outcome, reason, opening,
handoff, approval, what an approval lifted, who opened, the state after the step, and the messages and errors of the
person's operations. Every disagreement is a defect of the model or of the engine.

    python drt.py --gen wide --cases 200000 --out results/drt_wide.jsonl     # the generator over the whole subset

Where their sources are present, `props` (the engine's property tests' generators, scaled) and `traffic` (recorded
agent runs) are offered too. Rows are written per batch as they arrive, flushed to disk: the counts, and every
disagreement whole with its seed and input. The cases themselves are generated from seeds and never stored.
"""
from __future__ import annotations

import argparse
import copy
import json
import multiprocessing as mp
import os
import random
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def _root(start):
    """The folder that holds the `gate_table` package: walking up from this file, in any checkout."""
    d = start
    while True:
        if os.path.isdir(os.path.join(d, "gate_table")):
            return d
        up = os.path.dirname(d)
        if up == d:
            sys.exit("drt.py: no gate_table package above this folder")
        d = up


ROOT = _root(HERE)
sys.path.insert(0, ROOT)
PROPS_SRC = os.path.join(ROOT, "tests", "gate_table", "test_v4_properties.py")
TRAFFIC_SRC = os.path.join(HERE, "..", "overhead", "overhead01.py")

from gate_table import manager_v4  # noqa: E402
from gate_table.v4.engine import TableError, _iso_time  # noqa: E402

LEAN = os.path.join(HERE, ".lake/build/bin/drt")


# ── the case as the model reads it ────────────────────────────────────────────────────────────────────────────────

def enc(x):
    """A JSON value, tagged: no reader on the Lean side decides whether `1.0` is a float."""
    if x is None:
        return ["n"]
    if isinstance(x, bool):
        return ["b", x]
    if isinstance(x, int):
        return ["i", str(x)]
    if isinstance(x, float):
        n, d = x.as_integer_ratio()
        return ["f", str(n), d.bit_length() - 1, repr(x)]
    if isinstance(x, str):
        return ["s", x]
    if isinstance(x, list):
        return ["a", [enc(e) for e in x]]
    if isinstance(x, dict):
        return ["o", [[k, enc(v)] for k, v in x.items()]]
    raise TypeError(type(x))


def strings(x, out):
    if isinstance(x, str):
        out.add(x)
    elif isinstance(x, list):
        for e in x:
            strings(e, out)
    elif isinstance(x, dict):
        for k, v in x.items():
            out.add(k)
            strings(v, out)
    return out


def epoch_us(s):
    import datetime as dt
    t = _iso_time(s)
    if t is None:
        return None
    return (t - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)) // dt.timedelta(microseconds=1)


def lean_case(case):
    ss = strings([case["table"], case["ops"], case["view"]], set())
    iso = []
    for s in ss:
        u = epoch_us(s)
        if u is not None:
            iso.append([s, u])
    v = case["view"]
    ok, conds = cel_answers(case)
    pat_ok, str_check, mult_ok = check_answers(case)
    return {"id": case["id"], "table": enc(case["table"]),
            "ops": [{**{k: (enc(x) if k in ("args", "fields") else x) for k, x in op.items()}} for op in case["ops"]],
            "oracle": {"fold": [[s, s.casefold()] for s in ss], "blank": [s for s in ss if s.strip() == ""],
                       "iso": iso, "cel_ok": ok, "cond": conds, "pattern_ok": pat_ok, "str_check": str_check,
                       "multiple_ok": mult_ok, "expr": expr_answers(case)},
            "view": {"records": [[k, enc(key), enc(r)] for k, key, r in v.get("records", [])],
                     "noanswer": [[k, enc(key)] for k, key in v.get("noanswer", [])],
                     "lists": [[n, [enc(e) for e in xs]] for n, xs in v.get("lists", {}).items()],
                     **({"clock": v["clock"]} if v.get("clock") is not None else {})}}


# ── the case as the engine reads it ──────────────────────────────────────────────────────────────────────────────

def canon(x):
    return json.dumps(x, sort_keys=True)


class View:
    """The company's system: records by kind and key, lists, a clock. A key in `noanswer` is a system that does not
    answer. Lists compare as canonical JSON, the same answer the model's oracle gives."""

    def __init__(self, data):
        self.recs = {canon([k, key]): r for k, key, r in data.get("records", [])}
        self.down = {canon([k, key]) for k, key in data.get("noanswer", [])}
        self.lists = {n: {canon(e) for e in xs} for n, xs in data.get("lists", {}).items()}
        self.now = data.get("clock")

    def record(self, kind, key):
        k = canon([kind, key])
        if k in self.down:
            raise RuntimeError("no answer")
        return copy.deepcopy(self.recs.get(k))

    def listed(self, name):
        have = self.lists.get(name, set())

        class _In:
            def __contains__(self, x):
                return canon(x) in have
        return _In()

    def clock(self):
        if self.now is None:
            raise RuntimeError("no clock")
        return self.now

    def day(self):
        raise RuntimeError("no day")

    def actor(self):
        raise RuntimeError("no actor")


def norm_state(s):
    s = s or {}
    return {"one_shot": list(s.get("one_shot", [])), "openers": sorted([k, v] for k, v in s.get("openers", {}).items()),
            "held": sorted([k, v] for k, v in s.get("held", {}).items()), "closings": list(s.get("closings", []))}


def err_name(e):
    if isinstance(e, TableError) or not isinstance(e, ValueError):
        return type(e).__name__
    return str(e)


def run_python(case):
    table, view = case["table"], View(case["view"])
    state, last, out = {}, None, []
    for op in case["ops"]:
        kind = op["op"]
        try:
            if kind == "decide":
                rec, state = manager_v4.decide(table, {"tool": op["tool"], "args": op["args"]}, view, state)
                last = rec
                reads = rec.get("reads") or {}
                out.append({"outcome": "ask" if rec.get("ask") else rec["outcome"], "reason": rec["reason"],
                            "opening": rec.get("opening") == "once", "handoff": bool(rec.get("handoff")),
                            "approval": reads.get("approval"), "asked": reads.get("asked", ""),
                            "opened_by": rec.get("opened_by", ""), "state": norm_state(state)})
            elif kind == "open":
                why, state = manager_v4.open_once(table, op["tool"], op["args"], op.get("by"), view, state)
                out.append({"msg": why, "state": norm_state(state)})
            elif kind == "close":
                why, state = manager_v4.close(table, op["tool"], op["fields"], None, state)
                out.append({"msg": why, "state": norm_state(state)})
            elif kind in ("ran", "release"):
                if last is None:
                    out.append({"error": "no decision"})
                elif kind == "ran":
                    _, state = manager_v4.ran(table, last, view, state)
                    out.append({"state": norm_state(state)})
                else:
                    state = manager_v4.release(table, last, state)
                    out.append({"state": norm_state(state)})
        except Exception as e:  # noqa: BLE001  the engine raised: its class name, or a ValueError's message
            out.append({"error": err_name(e)})
    return out


UNREADABLE = "the table could not be read"


def normalize(steps, scope):
    """A table refused whole: the class of the exception in the reason is not modelled."""
    if scope != "invalid":
        return steps
    out = []
    for s in steps:
        s = dict(s)
        if s.get("reason", "").startswith(UNREADABLE):
            s["reason"] = UNREADABLE
        if "error" in s and s["error"] in ("TableError", "TypeError", "AttributeError", "KeyError"):
            s["error"] = "TableError"
        out.append(s)
    return out


# ── generators ───────────────────────────────────────────────────────────────────────────────────────────────────

ALPHA = "abcde"
WIDE = "abAB ßẞİıﬁǅΣσς😀*.,;\n"
WORDS = ("allow", "deny", "ask")
TEXT_OPS = ("equals", "starts_with", "ends_with", "contains", "wildcard", "in")
NUMBERS = [0, 1, -1, 100, 100.0, 1.5, -0.0, 0.0, 1e16, 0.1, 2, 2.0, 99.99]
CLOCK = "2026-12-15T12:00:00Z"


def word_text(rng, alphabet=ALPHA, lo=0, hi=4):
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(lo, hi)))


def name(rng, taken):
    while True:
        n = rng.choice(["a", "b", "c", "id", "amount", "to", "x", "_principal", "msg", "ß", "Key"]) + \
            rng.choice(["", "", str(rng.randint(0, 9))])
        if n not in taken:
            return n


def scalar(rng, pool):
    p = rng.random()
    if p < 0.35 and pool:
        return rng.choice(pool)
    if p < 0.55:
        return word_text(rng, rng.choice([ALPHA, WIDE]), 0, 5)
    if p < 0.7:
        return rng.choice(NUMBERS)
    if p < 0.8:
        return rng.choice([True, False, None])
    if p < 0.9:
        return word_text(rng, ALPHA, 1, 3).upper()
    return str(rng.choice(NUMBERS))


def gen_operand(rng, op, sets, lists, pool):
    p = rng.random()
    if p < 0.15 and sets:
        return {"set": rng.choice(sorted(sets))}
    if p < 0.25 and op in ("equals", "in") and lists:
        return {"list": rng.choice(sorted(lists))}
    if p < 0.4 and op in ("equals", "in"):
        return rng.choice(NUMBERS + [True, False, None])
    if p < 0.6 and pool:
        s = rng.choice(pool)
        if isinstance(s, str):
            return s if rng.random() < 0.7 else s.upper()
    return word_text(rng, rng.choice([ALPHA, WIDE, ALPHA + "*"]), 0, 3)


def gen_line(rng, sets, lists, pool, every=False):
    word = rng.choice(("deny", "ask") if every else WORDS)
    op = rng.choice(TEXT_OPS + (() if every else ("min", "max")))
    if op in ("min", "max"):
        m = {op: rng.choice(NUMBERS)}
    else:
        if rng.random() < 0.3:
            v = [gen_operand(rng, op, sets, lists, pool) for _ in range(rng.randint(1, 3))]
        else:
            v = gen_operand(rng, op, sets, lists, pool)
        m = {op: v}
    line = {word: m}
    if rng.random() < 0.15:
        line["case"] = rng.choice(["fold", "exact"])
    if word != "allow" and rng.random() < 0.3:
        line["else"] = "because " + word_text(rng)
    return line


def gen_field(rng, ctx, depth=0):
    sets, lists, pool = ctx["sets"], ctx["lists"], ctx["pool"]
    ways = ["rules", "rules", "any"] + (["fields", "one_of"] if depth < 2 else [])
    way = rng.choice(ways)
    f = {}
    if way == "rules":
        f["rules"] = [gen_line(rng, sets, lists, pool) for _ in range(rng.randint(1, 4))]
    elif way == "any":
        f["any"] = True
    elif way == "fields":
        fs = {}
        for _ in range(rng.randint(1, 3)):
            fs[name(rng, set(fs))] = gen_field(rng, ctx, depth + 1)
        f["fields"] = fs
        if rng.random() < 0.3:
            f["other_keys"] = gen_field(rng, ctx, depth + 1)
        if rng.random() < 0.2:
            f["present_one_of"] = [rng.sample(sorted(fs), rng.randint(1, len(fs))) for _ in range(rng.randint(1, 2))]
        if rng.random() < 0.15:
            f[rng.choice(["min_keys", "max_keys"])] = rng.randint(0, 3)
    else:
        f["one_of"] = [gen_field(rng, ctx, depth + 1) for _ in range(rng.randint(1, 3))]
    r = rng.random()
    if r < 0.15:
        f["type"] = rng.choice(["string", "number", "integer", "boolean", "null", "object",
                                ["string", "null"], ["number", "boolean"]])
    elif r < 0.25:
        f[rng.choice(["min_length", "max_length"])] = rng.randint(0, 4)
    elif r < 0.35:
        f[rng.choice(["minimum", "maximum", "exclusive_minimum", "exclusive_maximum"])] = rng.choice(NUMBERS)
    if way != "fields" and rng.random() < 0.25:
        f["list"] = rng.choice([True, "only", False])
        if rng.random() < 0.4:
            f[rng.choice(["min_items", "max_items"])] = rng.randint(0, 3)
        if rng.random() < 0.3:
            f["unique_items"] = rng.choice([True, False])
    if rng.random() < 0.15:
        f["required"] = rng.choice([True, False])
    if rng.random() < 0.1:
        f["case"] = rng.choice(["fold", "exact"])
    if rng.random() < 0.15:
        f["else"] = "field says no " + word_text(rng)
    return f


def gen_value(rng, spec, ctx, depth=0):
    pool = ctx["pool"]
    if depth > 3:
        return scalar(rng, pool)
    if spec.get("list") and rng.random() < 0.5:
        inner = {k: v for k, v in spec.items() if k != "list"}
        return [gen_value(rng, inner, ctx, depth + 1) for _ in range(rng.randint(0, 3))]
    if rng.random() < 0.08:
        return [scalar(rng, pool) for _ in range(rng.randint(0, 2))]
    if "fields" in spec and rng.random() < 0.9:
        return gen_args(rng, spec["fields"], ctx, spec.get("other_keys"), depth + 1)
    if "one_of" in spec:
        return gen_value(rng, rng.choice(spec["one_of"]), ctx, depth + 1)
    if "rules" in spec and rng.random() < 0.6:
        line = rng.choice(spec["rules"])
        (op, val), = line[next(w for w in WORDS if w in line)].items()
        vals = val if isinstance(val, list) else [val]
        o = rng.choice(vals)
        if isinstance(o, dict) and "set" in o:
            o = rng.choice(ctx["sets"][o["set"]] or [""])
        elif isinstance(o, dict):
            o = rng.choice(ctx["lists"][o["list"]] or [None])
        if isinstance(o, str):
            o = o.replace("*", word_text(rng, WIDE, 0, 2))
            o = rng.choice([o, o.upper(), o + word_text(rng), word_text(rng) + o, o.casefold()])
        elif isinstance(o, (int, float)) and not isinstance(o, bool) and rng.random() < 0.4:
            o = rng.choice([o, float(o), int(o) if float(o).is_integer() else o, o + 1, str(o)])
        return o
    return scalar(rng, pool)


def gen_args(rng, fields, ctx, other=None, depth=0):
    args = {}
    for n, spec in fields.items():
        if rng.random() < 0.85:
            args[n] = gen_value(rng, spec, ctx, depth)
    for _ in range(rng.choice([0, 0, 0, 1]) + (other is not None and rng.random() < 0.5)):
        args[name(rng, set(fields) | set(args))] = scalar(rng, ctx["pool"]) if other is None or rng.random() < 0.5 \
            else gen_value(rng, other, ctx, depth + 1)
    items = list(args.items())
    rng.shuffle(items)                                  # the agent writes its keys in any order
    return dict(items)


def gen_table(rng, ctx):
    sets, lists = ctx["sets"], ctx["lists"]
    for _ in range(rng.randint(0, 2)):
        sets[name(rng, set(sets))] = [word_text(rng, rng.choice([ALPHA, WIDE]), 0, 3) for _ in range(rng.randint(0, 3))]
    for _ in range(rng.randint(0, 2)):
        lists["l" + str(len(lists))] = [scalar(rng, []) for _ in range(rng.randint(0, 3))]
    ctx["pool"] = [x for xs in sets.values() for x in xs] + [x for xs in lists.values() for x in xs] + \
        [word_text(rng) for _ in range(3)] + rng.sample(NUMBERS, 3)
    tools = {}
    for _ in range(rng.randint(1, 3)):
        fields = {}
        for _ in range(rng.randint(1, 4)):
            fields[name(rng, set(fields))] = gen_field(rng, ctx)
        tool = {"fields": fields}
        r = rng.random()
        if r < 0.15:
            tool["ask"] = "a person approves " + word_text(rng)
        elif r < 0.22:
            tool["closed"] = "shut " + word_text(rng)
        elif r < 0.27:
            tool["handoff"] = "a person does it " + word_text(rng)
        if rng.random() < 0.25:
            tool["opened_by"] = [rng.choice(["clerk", "boss"])]
        if rng.random() < 0.15:
            tool["present_one_of"] = [rng.sample(sorted(fields), 1) for _ in range(rng.randint(1, 2))]
        if rng.random() < 0.3:
            reqs = []
            for _ in range(rng.randint(1, 2)):
                r = {"record": rng.choice(["invoice", "supplier"]), "key": rng.choice(sorted(fields))}
                if rng.random() < 0.6:
                    r["field"] = "state"
                    r["rules"] = [gen_line(rng, sets, lists, ["validated", "paid", "draft"]) for _ in range(rng.randint(1, 2))]
                if rng.random() < 0.3:
                    r["else"] = "the record says no"
                if rng.random() < 0.15:
                    r["case"] = rng.choice(["fold", "exact"])
                reqs.append(r)
            tool["requires"] = reqs
        tools[name(rng, set(tools)).strip("_") or "t"] = tool
    table = {"gate": 4, "table": word_text(rng, ALPHA, 1, 5), "version": rng.randint(1, 9), "tools": tools}
    if sets or rng.random() < 0.1:
        table["sets"] = sets
    if rng.random() < 0.3:
        table["every_value"] = [gen_line(rng, sets, lists, ctx["pool"], every=True) for _ in range(rng.randint(1, 3))]
    if rng.random() < 0.2:
        table["case"] = rng.choice(["exact", "fold"])
    return table


def add_approvals(rng, table, actions):
    apps = []
    for tool, args in rng.sample(actions, min(len(actions), rng.randint(1, 3))):
        tdef = table["tools"].get(tool)
        if not isinstance(tdef, dict) or "handoff" in tdef:
            continue
        keys = [k for k in args if k in tdef.get("fields", {})]
        if not keys:
            continue
        chosen = rng.sample(keys, rng.randint(1, len(keys)))
        fields = {}
        for k in chosen:
            v = args[k]
            if rng.random() < 0.2:                       # an approval of a value of another kind
                v = rng.choice([True, 1, 1.0, "1", None, v])
            fields[k] = v
        a = {"tool": tool, "fields": fields, "approved_by": "ada", "approved_at": "2026-12-01T09:00:00Z"}
        if rng.random() < 0.4:
            a["until"] = rng.choice(["2026-12-20T00:00:00Z", "2026-12-10T00:00:00+01:00", "2026-12-15T12:00:00Z",
                                     "2026-12-15T13:00:00+01:00"])
        apps.append(a)
    if apps:
        table["approvals"] = apps


MUTATIONS = [
    ("gate float", lambda t, r: t.__setitem__("gate", 4.0)),
    ("gate true", lambda t, r: t.__setitem__("gate", True)),
    ("gate text", lambda t, r: t.__setitem__("gate", "4")),
    ("version float", lambda t, r: t.__setitem__("version", 2.0)),
    ("version bool", lambda t, r: t.__setitem__("version", True)),
    ("unknown table key", lambda t, r: t.__setitem__("tolls", {})),
    ("sets falsy", lambda t, r: t.__setitem__("sets", r.choice([0, [], "", None, False]))),
    ("sets wrong", lambda t, r: t.__setitem__("sets", r.choice([["a"], {"s": "a"}, {"s": [1]}, 1]))),
    ("every falsy", lambda t, r: t.__setitem__("every_value", r.choice([0, "", None, {}, False]))),
    ("every wrong", lambda t, r: t.__setitem__("every_value", r.choice(["x", {"a": 1}, 1, True, [{"allow": {"equals": "a"}}]]))),
    ("case wrong", lambda t, r: t.__setitem__("case", r.choice(["Exact", None, 1]))),
    ("results", lambda t, r: t.__setitem__("results", r.choice(["open", "closed", "Open", None]))),
    ("minutes", lambda t, r: t.__setitem__("openings_expire_minutes", r.choice([5, 0, 1.5, True, -1]))),
    ("tools empty", lambda t, r: t.__setitem__("tools", r.choice([{}, [], None]))),
    ("approvals wrong", lambda t, r: t.__setitem__("approvals", r.choice([{}, None, [1], [{"tool": "nope"}]]))),
]


def field_paths(spec, out, path=()):
    out.append(path)
    if isinstance(spec, dict):
        for k, v in (spec.get("fields") or {}).items():
            field_paths(v, out, path + ("fields", k))
    return out


FIELD_MUTATIONS = [
    {"required": 1}, {"required": None}, {"list": 1}, {"list": 0}, {"list": "Only"}, {"type": None}, {"type": []},
    {"type": "array"}, {"type": ["string", 1]}, {"case": "Exact"}, {"any": 1}, {"min_length": -1}, {"min_length": 1.5},
    {"min_length": True}, {"maximum": "5"}, {"maximum": True}, {"min_items": 2.0}, {"unique_items": 1},
    {"else": "  "}, {"else": 5}, {"other_keys": {"any": True}}, {"present_one_of": None}, {"present_one_of": []},
    {"min_keys": 1}, {"rules": []}, {"rules": {}}, {"weird": 1}, {"rules": [{"allow": {"equals": "a"}, "deny": {"equals": "b"}}]},
    {"rules": [{"allow": {"equals": {"set": "nope"}}}]}, {"rules": [{"allow": {"starts_with": 5}}]},
    {"rules": [{"allow": {"min": "5"}}]}, {"rules": [{"allow": {"equals": []}}]},
    {"rules": [{"allow": {"starts_with": {"list": "l0"}}}]}, {"rules": [{"allow": {"equals": "a"}, "case": "x"}]},
]

TOOL_MUTATIONS = [
    {"ask": ""}, {"ask": " "}, {"closed": 1}, {"reply": "read this"}, {"effect": "write"}, {"effect": "delete"},
    {"opened_by": []}, {"opened_by": [""]}, {"opened_by": "boss"}, {"requires": "x"}, {"requires": 0},
    {"requires": [{"record": "r", "key": "zz"}]}, {"fields": None}, {"fields": []}, {"present_one_of": [["nope"]]},
    {"opening_expires_minutes": 0}, {"conditions": []}, {"conditions": None}, {"weird": 1},
    {"requires": [{"record": "r", "key": "KEY", "case": "weird"}]},
]


def mutate(rng, table):
    t = copy.deepcopy(table)
    p = rng.random()
    if p < 0.35:
        what, fn = rng.choice(MUTATIONS)
        fn(t, rng)
        return what, t
    tname = rng.choice(sorted(t["tools"]))
    tool = t["tools"][tname]
    if p < 0.6:
        m = copy.deepcopy(rng.choice(TOOL_MUTATIONS))
        if "requires" in m and isinstance(m["requires"], list):
            m["requires"][0]["key"] = rng.choice(sorted(tool["fields"]) + ["zz"]) if m["requires"][0]["key"] == "KEY" \
                else m["requires"][0]["key"]
        tool.update(m)
        return "tool " + json.dumps(m), t
    fname = rng.choice(sorted(tool["fields"]))
    paths = field_paths(tool["fields"][fname], [])
    path = rng.choice(paths)
    spec = tool["fields"][fname]
    for k in path:
        spec = spec[k]
    m = copy.deepcopy(rng.choice(FIELD_MUTATIONS))
    spec.update(m)
    return "field " + json.dumps(m), t


def gen_view(rng, table, actions, ctx):
    recs, down = [], []
    for tool, args in actions:
        tdef = table["tools"].get(tool) if isinstance(table.get("tools"), dict) else None
        for r in (tdef or {}).get("requires", []) if isinstance(tdef, dict) and isinstance(tdef.get("requires"), list) else []:
            if not isinstance(r, dict) or r.get("key") not in args:
                continue
            key = args[r["key"]]
            p = rng.random()
            if p < 0.6:
                recs.append([r.get("record"), key, rng.choice([{"state": rng.choice(["validated", "paid", "draft", "VALIDATED"])},
                                                                {"other": 1}, {"state": 5}, "not a dict", None])])
            elif p < 0.75:
                down.append([r.get("record"), key])
    clock = rng.choice([CLOCK, CLOCK, None, "not a time"])
    return {"records": recs, "noanswer": down, "lists": ctx["lists"], "clock": clock}


def gen_ops(rng, table, actions):
    ops = []
    tools = table.get("tools") if isinstance(table.get("tools"), dict) else {}
    for _ in range(rng.randint(4, 12)):
        p = rng.random()
        tool, args = rng.choice(actions)
        if p < 0.55:
            ops.append({"op": "decide", "tool": tool, "args": args})
        elif p < 0.7:
            ops.append({"op": "open", "tool": tool, "args": args, "by": rng.choice([None, "owner", "clerk", "boss", "", "eve"])})
        elif p < 0.82:
            if args and rng.random() < 0.8:
                ks = rng.sample(sorted(args), rng.randint(1, len(args)))
                fields = {k: (args[k] if rng.random() < 0.8 else rng.choice([True, 1, 1.0, "1", None])) for k in ks}
            else:
                fields = rng.choice([{}, {"zz": 1}, "x"])
            ops.append({"op": "close", "tool": tool if rng.random() < 0.9 else "nope", "fields": fields})
        else:
            ops.append({"op": rng.choice(["ran", "release"])})
    if not any(o["op"] == "decide" for o in ops):
        tool, args = actions[0]
        ops.insert(0, {"op": "decide", "tool": tool, "args": args})
    return ops


def gen_wide(rng, cid):
    ctx = {"sets": {}, "lists": {}, "pool": []}
    table = gen_table(rng, ctx)
    actions = []
    for _ in range(rng.randint(1, 3)):
        if rng.random() < 0.08:
            actions.append((name(rng, set(table["tools"])), {"a": scalar(rng, ctx["pool"])}))
        else:
            tool = rng.choice(sorted(table["tools"]))
            actions.append((tool, gen_args(rng, table["tools"][tool]["fields"], ctx)))
    if rng.random() < 0.4:
        add_approvals(rng, table, actions)
    mutation = ""
    if rng.random() < 0.15:
        mutation, table = mutate(rng, table)
    view = gen_view(rng, table, actions, ctx)
    return {"id": cid, "table": table, "ops": gen_ops(rng, table, actions), "view": view, "mutation": mutation}


def gen_props(rng, cid):
    """The generators of the engine's property tests, scaled, with sequences of operations."""
    sys.path.insert(0, os.path.dirname(PROPS_SRC))
    import test_v4_properties as tp
    table = tp.gen_table(rng)
    actions = [tp.gen_action(rng, table) for _ in range(rng.randint(1, 4))]
    return {"id": cid, "table": table, "ops": gen_ops(rng, table, actions),
            "view": {"records": [], "noanswer": [], "lists": {}, "clock": CLOCK}, "mutation": ""}


_STREAMS = []


def _streams():
    """The recorded agent runs: every shadow run file, its calls in recorded order."""
    if not _STREAMS:
        sys.path.insert(0, os.path.dirname(TRAFFIC_SRC))
        import overhead01
        _STREAMS.extend(overhead01.streams())
    return _STREAMS


OPAQUE = set()     # CEL conditions, patterns, formats and number texts: answered below by the engine's own code
import re as _re_mod  # noqa: E402
READS_MORE = _re_mod.compile(r"\b(args|principal|now|today)\b")   # an `expr` line reading more than its value


def opaque(table):
    """Whether a table uses a check the model treats as opaque (CEL, regular expressions, formats): its answers come
    from the engine's own libraries, which the DRT oracle does not reproduce, so such a case is counted, not compared."""
    def spec(f):
        if not isinstance(f, dict):
            return False
        if OPAQUE & set(f) or any(isinstance(l, dict) and READS_MORE.search(str((l.get("allow") or l.get("deny")
                                  or l.get("ask") or {}).get("expr", "")))
                                  for l in f.get("rules") or [] if isinstance(f.get("rules"), list)):
            return True
        return any(spec(x) for x in (f.get("fields") or {}).values()) or spec(f.get("other_keys")) or \
            any(spec(x) for x in f.get("one_of") or [])
    tools = table.get("tools") if isinstance(table.get("tools"), dict) else {}
    return any(any(spec(f) for f in (t.get("fields") or {}).values())
               for t in tools.values() if isinstance(t, dict))


STR_CHECKS = ("pattern", "as_integer", "format", "as_number")


def check_answers(case):
    """The engine's own answers to the opaque field checks (`Gate._check` on one key at a time): which patterns
    compile, each text check on each text the case's actions carry, each `multiple_of` on each number."""
    import re as _re
    from gate_table.v4.engine import Gate
    specs, mults = [], []

    def walk_spec(f):
        if not isinstance(f, dict):
            return
        for k in STR_CHECKS:
            if k in f:
                specs.append((k, f[k]))
        if "multiple_of" in f:
            mults.append(f["multiple_of"])
        for x in (f.get("fields") or {}).values() if isinstance(f.get("fields"), dict) else ():
            walk_spec(x)
        walk_spec(f.get("other_keys"))
        for x in f.get("one_of") or [] if isinstance(f.get("one_of"), list) else []:
            walk_spec(x)
    table = case["table"]
    tools = table.get("tools") if isinstance(table, dict) and isinstance(table.get("tools"), dict) else {}
    for t in tools.values():
        if isinstance(t, dict) and isinstance(t.get("fields"), dict):
            for f in t["fields"].values():
                walk_spec(f)
    texts, nums = set(), []

    def walk_val(x):
        if isinstance(x, str):
            texts.add(x)
        elif isinstance(x, (int, float)) and not isinstance(x, bool):
            nums.append(x)
        elif isinstance(x, list):
            for e in x:
                walk_val(e)
        elif isinstance(x, dict):
            for v in x.values():
                walk_val(v)
    for op in case["ops"]:
        walk_val(op.get("args"))
    pat_ok = []
    for k, sp in specs:
        if k == "pattern" and isinstance(sp, str):
            try:
                _re.compile(sp)
                pat_ok.append(sp)
            except _re.error:
                pass
    str_check, seen = [], set()
    for k, sp in specs:
        for v in texts:
            key = canon([k, sp, v])
            if key in seen:
                continue
            seen.add(key)
            try:
                why = Gate._check(v, {k: sp}, "AT")
            except Exception:  # noqa: BLE001  a spec the table refuses: never read on a value
                continue
            str_check.append([k, enc(sp), v, "" if why is None else why[len("AT: "):]])
    mult_ok = []
    for m in mults:
        for v in nums:
            try:
                if Gate._check(v, {"multiple_of": m}, "AT") is None:
                    mult_ok.append([enc(v), enc(m)])
            except Exception:  # noqa: BLE001
                pass
    return sorted(set(pat_ok)), str_check, mult_ok


def expr_answers(case):
    """The engine's CEL answer of every `expr` line (reading only `value`) on every value the case's actions carry."""
    from gate_table.v4.engine import Gate, _Unread, _NONE
    srcs = set()

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k == "expr" and isinstance(v, str):
                    srcs.add(v)
                else:
                    walk(v)
        elif isinstance(x, list):
            for e in x:
                walk(e)
    table = case["table"]
    tools = table.get("tools") if isinstance(table, dict) and isinstance(table.get("tools"), dict) else {}
    for t in tools.values():
        if isinstance(t, dict):
            walk(t.get("fields"))
    walk(table.get("every_value") if isinstance(table, dict) else None)
    if not srcs:
        return []
    vals = {}

    def walk_val(x):
        vals[canon(x)] = x
        if isinstance(x, list):
            for e in x:
                walk_val(e)
        elif isinstance(x, dict):
            for v in x.values():
                walk_val(v)
            for k in x:
                vals[canon(k)] = k
    for op in case["ops"]:
        walk_val(op.get("args"))
    try:
        g = Gate(table)
    except Exception:  # noqa: BLE001
        return []
    out = []
    for src in sorted(srcs):
        for v in vals.values():
            g._view, g._principal, g._act, g._tdef, g._result, g._args = None, None, None, {}, _NONE, {}
            try:
                out.append([src, enc(v), g._eval(src, v, with_value=True)])
            except _Unread:
                pass
            except Exception:  # noqa: BLE001
                pass
    return out


def cel_answers(case):
    """The engine's own answers to the opaque CEL questions of a case: which expressions compile, and each condition
    of each decided action (the condition read as the engine reads it, on the arguments the table reads)."""
    from gate_table.v4.engine import Gate, _Unread, _NONE, _cel_error
    table = case["table"]
    tools = table.get("tools") if isinstance(table, dict) and isinstance(table.get("tools"), dict) else {}
    exprs = {c["expr"] for t in tools.values() if isinstance(t, dict)
             for c in (t.get("conditions") or []) if isinstance(t.get("conditions"), list)
             and isinstance(c, dict) and isinstance(c.get("expr"), str)}
    def walk(x):                                       # `expr` lines too, in fields and table-wide lines
        if isinstance(x, dict):
            for k, v in x.items():
                if k == "expr" and isinstance(v, str):
                    exprs.add(v)
                else:
                    walk(v)
        elif isinstance(x, list):
            for e in x:
                walk(e)
    for t in tools.values():
        if isinstance(t, dict):
            walk(t.get("fields"))
            walk(t.get("requires"))
    walk(table.get("every_value") if isinstance(table, dict) else None)
    ok = sorted(e for e in exprs if _cel_error(e) is None)
    out = []
    try:
        g = Gate(table)
    except Exception:  # noqa: BLE001  a table the engine refuses: no condition is read
        return ok, out
    view = View(case["view"])
    seen = set()
    for op in case["ops"]:
        if op["op"] not in ("decide", "open"):
            continue
        tdef = tools.get(op["tool"])
        if not isinstance(tdef, dict) or not tdef.get("conditions"):
            continue
        plain = {k: v for k, v in op["args"].items() if k not in manager_v4.RESERVED}
        key = canon([op["tool"], plain])
        if key in seen:
            continue
        seen.add(key)
        for i, c in enumerate(tdef["conditions"], 1):
            g._view, g._principal, g._act, g._tdef, g._result, g._args = view, None, None, tdef, _NONE, plain
            try:
                res = ["yes" if g._eval(c["expr"]) is True else "no"]
            except _Unread as u:
                res = ["unread", u.missing]
            out.append([op["tool"], i, enc(plain), *res])
    return ok, out


def gen_traffic(rng, cid):
    """One recorded stream: the skill's own table (`harness/run.py table_for`), its calls decided in order."""
    sys.path.insert(0, ROOT)
    from harness import run as hrun, skill as hskill
    path, rows = _streams()[int(cid.split(":")[1])]
    table = hrun.table_for(hskill.load(rows[0]["skill"]))
    ops = [{"op": "decide", "tool": st["tool"], "args": {"arguments": st["args"]}}
           for r in rows for st in r["steps"] if isinstance(st, dict) and isinstance(st.get("args"), dict) and st.get("tool")]
    return {"id": cid, "table": table, "ops": ops, "view": {"records": [], "noanswer": [], "lists": {}, "clock": CLOCK},
            "mutation": "", "stream": path}


GENS = {"wide": gen_wide}
if os.path.exists(PROPS_SRC):
    GENS["props"] = gen_props
if os.path.exists(TRAFFIC_SRC):
    GENS["traffic"] = gen_traffic


class _Writer:
    """Rows appended and flushed to disk as they arrive, for a checkout without the lab's own writer: a run killed
    half way keeps every row written, and a run started again skips the batches already there."""

    def __init__(self, out):
        self.out = out
        self.chiavi = set()
        if os.path.exists(out):
            for line in open(out, encoding="utf-8"):
                try:
                    r = json.loads(line)
                    self.chiavi.add((r["gen"], r["seed"]))
                except (ValueError, KeyError):
                    continue

    def __enter__(self):
        self.f = open(self.out, "a", encoding="utf-8")
        return self

    def versa(self, row):
        self.f.write(json.dumps(row, ensure_ascii=False) + "\n")
        self.f.flush()
        os.fsync(self.f.fileno())

    def __exit__(self, *_):
        self.f.close()


# ── running both and comparing ───────────────────────────────────────────────────────────────────────────────────

def work(job):
    gen, seed, n, keep = job
    rng = random.Random(f"{gen}:{seed}")
    lean = subprocess.Popen([LEAN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    counts = {"cases": 0, "decided": 0, "steps": 0, "agree": 0, "disagree": 0, "out_of_scope": 0,
              "scope": {}, "outcomes": {}, "lean_errors": 0}
    bad = []
    t0 = time.time()
    for i in range(n):
        case = GENS[gen](rng, f"{gen}:{seed}:{i}")
        if opaque(case["table"]):
            counts["opaque"] = counts.get("opaque", 0) + 1
            continue
        py = run_python(case)
        lean.stdin.write(json.dumps(lean_case(case), ensure_ascii=False) + "\n")
        lean.stdin.flush()
        got = json.loads(lean.stdout.readline())
        counts["cases"] += 1
        if "error" in got:
            counts["lean_errors"] += 1
            if len(bad) < keep:
                bad.append({"case": case, "python": py, "lean": got})
            continue
        scope = got["scope"]
        counts["scope"][scope.split(":")[0]] = counts["scope"].get(scope.split(":")[0], 0) + 1
        if scope.startswith("out:"):
            counts["out_of_scope"] += 1
            continue
        a, b = normalize(py, scope), normalize(got["steps"], scope)
        counts["steps"] += len(a)
        counts["decided"] += sum(1 for s in a if "outcome" in s)
        for s in a:
            if "outcome" in s:
                counts["outcomes"][s["outcome"]] = counts["outcomes"].get(s["outcome"], 0) + 1
        if a == b:
            counts["agree"] += 1
        else:
            counts["disagree"] += 1
            if len(bad) < keep:
                first = next(j for j, (x, y) in enumerate(zip(a + [None] * 99, b + [None] * 99)) if x != y)
                bad.append({"case": case, "scope": scope, "step": first, "op": case["ops"][first] if first < len(case["ops"]) else None,
                            "python": a[first] if first < len(a) else None, "lean": b[first] if first < len(b) else None})
    lean.stdin.close()
    lean.wait()
    return {"gen": gen, "seed": seed, **counts, "seconds": round(time.time() - t0, 1), "disagreements": bad}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", default="wide", choices=sorted(GENS))
    ap.add_argument("--cases", type=int, default=10000)
    ap.add_argument("--batch", type=int, default=2000)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--keep", type=int, default=5)
    ap.add_argument("--out", required=True)
    ap.add_argument("--first-seed", type=int, default=0)
    a = ap.parse_args()
    vaso_src = os.path.join(ROOT, "forge", "agent_harness")
    if os.path.exists(os.path.join(vaso_src, "vaso.py")):
        sys.path.insert(0, vaso_src)
        from vaso import Vaso
        vaso = Vaso(a.out, chiave=lambda r: (r["gen"], r["seed"]))
    else:
        vaso = _Writer(a.out)
    done = vaso.chiavi
    jobs = [(a.gen, s, a.batch, a.keep) for s in range(a.first_seed, a.first_seed + a.cases // a.batch)
            if (a.gen, s) not in done]
    tot = {"cases": 0, "decided": 0, "disagree": 0}
    with vaso, mp.Pool(a.workers) as pool:
        for row in pool.imap_unordered(work, jobs):
            vaso.versa(row)
            for k in tot:
                tot[k] += row[k]
            print(f"seed {row['seed']}: {row['cases']} cases, {row['decided']} decisions, "
                  f"{row['disagree']} disagree, {row['out_of_scope']} out of scope, {row['seconds']}s | total {tot}",
                  flush=True)


if __name__ == "__main__":
    main()
