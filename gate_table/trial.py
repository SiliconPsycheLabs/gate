"""A table tried on recorded actions, with the gate version 4: the same action, in the state it was
recorded in.

    try_rows(table, rows) -> one result per row
        row:    {"id", "door", "args", "reads", "state", "opened"}
        result: [id, passes, reason, missing, alone]
            passes   the table lets the action through, in the state it was recorded in (openings included)
            reason   the fixed reason when it does not
            missing  the row's record does not hold something the table reads (a record, a list, the clock): the row
                     could not be tried
            alone    for an action a person had opened: whether the table lets it through without the opening

Pure and deterministic: no database, no network, no model. It runs in a process of its own (the caller's event
loop never waits on it).
"""
from . import manager_v4
from .view import SentView


def _again(table, door, args, reads, state):
    view = SentView(manager_v4.replayed(reads))         # the day a rule read is fed back, not asked again
    args = dict(args) if isinstance(args, dict) else {}
    if isinstance((reads or {}).get("principal"), dict):
        args["_principal"] = reads["principal"]
    rec, _ = manager_v4.decide(table, {"tool": door, "args": args}, view, state or {})
    return (None if rec["outcome"] == "pass" else (rec.get("reason") or "does not pass")), bool(view.missing)


def try_rows(table, rows):
    out = []
    for r in rows:
        why, missing = _again(table, r["door"], r["args"], r["reads"], r["state"])
        alone = None
        if r.get("opened"):
            alone = _again(table, r["door"], r["args"], r["reads"], {})[0] is None
        out.append([r["id"], why is None, why or "", missing, alone])
    return out


def affected(base, draft):
    """The tools whose answers can differ between two tables: None means every tool (something outside the tools
    changed: the sets, every value's lines, the plans, the results' default)."""
    key = "tools" if (draft or {}).get("gate") == 4 or (base or {}).get("gate") == 4 else "doors"
    skip = (key, "version", "source", "table")
    if {k: v for k, v in (base or {}).items() if k not in skip} != {k: v for k, v in (draft or {}).items() if k not in skip}:
        return None
    a, b = (base or {}).get(key, {}), (draft or {}).get(key, {})
    return sorted(d for d in set(a) | set(b) if a.get(d) != b.get(d))
