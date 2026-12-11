"""Last known good: for each thing an owner watches, the values of the last run that went through and that nobody
flagged (engine 4.7.0; `elements` and shared records, 4.8.0).

The gate keeps no memory. A tool of the owner's table declares what is watched:

    "last_good": {"key": "args.supplier", "values": {"iban": "sup.iban"}}

The gate reports those values with each answer; when the company's side says the action ran, the log keeps them
(`reads.last_good`, with `ran`). The record a rule reads (`last_good_<tool>`, by the key) is a function of those runs
and of the flags people put on them, and of nothing else. This module is that function, shared by the hosted service
and by a customer who computes the record from an export of the sealed log:

    python -m splabs_gate.last_good export.ndjson            # every record the export gives, one JSON per line

Standard library only.
"""
from __future__ import annotations

import json
import sys

KNOWN_MAX = 50          # values kept per watched name in `known`; the oldest leave first
ELEMENTS_MAX = 500      # elements kept per watched list in `elements` (4.8.0); the oldest leave first
KIND = "last_good_"     # the records are read as `last_good_<tool>`


def key_text(key) -> str:
    """A key as it is stored and compared: its JSON form, so the text "12" and the number 12 are two keys."""
    return json.dumps(key, sort_keys=True, ensure_ascii=False, default=str)


def _seen(store: dict, name: str, value, cap: int) -> None:
    seen = store.setdefault(name, [])
    if value in seen:
        seen.remove(value)                       # a value seen again is the newest again
    seen.append(value)
    del seen[:-cap]


def _take(known: dict, elements: dict, values: dict) -> None:
    """One run's values into `known` (each value whole) and, for a value that is a list (the recipients of a mail,
    the reviewers of a change), into `elements` (each element of it, 4.8.0): a rule can then ask whether every
    recipient of this action was a recipient of a run that went through."""
    for n, v in (values or {}).items():
        if v is None:                            # a value the run did not carry (an optional field left out)
            continue
        _seen(known, n, v, KNOWN_MAX)
        if isinstance(v, list):
            for e in v:
                _seen(elements, n, e, ELEMENTS_MAX)


def _carried(run: dict) -> dict:
    """The values a run carried: a null is a value it did not carry."""
    return {n: v for n, v in (run.get("values") or {}).items() if v is not None}


def fold(runs: list[dict]) -> dict | None:
    """The record of one key from its runs, oldest first, the flagged ones already left out. A run is {"action": id of
    the action in the log, "values": {name: value}, "at": when it ran, "by": who confirmed it, "" when the rules let
    it through alone}. None when there is no run. `last` holds, for each name, its value in the newest run that
    carried it: with a record several tools share (4.8.0), a run of a tool that carries no amount leaves the amount of
    the last payment where it was; for a tool whose runs carry the same names, it is the last run's values."""
    if not runs:
        return None
    known: dict = {}
    elements: dict = {}
    values: dict = {}
    for r in runs:
        _take(known, elements, r.get("values") or {})
        values.update(_carried(r))               # each name: its value in the newest run that carried it
    last = runs[-1]
    return {"last": values, "known": known, "elements": elements, "action": last.get("action"),
            "at": last.get("at"), "by": last.get("by") or "", "runs": len(runs)}


def add(record: dict | None, run: dict) -> dict:
    """The record after one more run: the same result as folding every run again, without reading them. A record kept
    before 4.8.0 has no `elements`: they are computed again from the runs (`fold`) by the service's daily check."""
    if not record:
        return fold([run])
    known = {n: list(v) for n, v in (record.get("known") or {}).items()}
    elements = {n: list(v) for n, v in (record.get("elements") or {}).items()}
    _take(known, elements, run.get("values") or {})
    return {"last": {**(record.get("last") or {}), **_carried(run)}, "known": known, "elements": elements,
            "action": run.get("action"),
            "at": run.get("at"), "by": run.get("by") or "", "runs": int(record.get("runs") or 0) + 1}


def changes(record: dict | None, values: dict) -> list[dict]:
    """For the person who is asked: what differs from the last run that went through, value by value. A watched value
    that is itself a set of parameters (a configuration) is compared parameter by parameter."""
    if not record:
        return [{"what": n, "was": None, "now": v, "note": "never done before"} for n, v in sorted(values.items())]
    out, last = [], record.get("last") or {}
    for n, now in sorted(values.items()):
        if now is None:                          # not carried by this action: nothing to compare
            continue
        if n not in last:
            out.append({"what": n, "was": None, "now": now, "note": "not watched at the last run"})
            continue
        was = last[n]
        if isinstance(was, dict) and isinstance(now, dict):
            for k in sorted(set(was) | set(now)):
                if (k in was) != (k in now) or was.get(k) != now.get(k):
                    out.append({"what": f"{n}.{k}", "was": was[k] if k in was else "(not there)",
                                "now": now[k] if k in now else "(not there)"})
        elif isinstance(was, list) and isinstance(now, list):
            seen = (record.get("elements") or {}).get(n, was)
            added = [e for e in now if e not in seen]
            gone = [e for e in was if e not in now]
            if added or gone:
                out.append({"what": n, "was": was, "now": now, "added": added, "removed": gone,
                            **({"note": "never seen before: " + ", ".join(map(str, added))} if added else {})})
        elif was != now:
            out.append({"what": n, "was": was, "now": now})
    return out


def of_action(row: dict):
    """(table, record name, key text, run) of a logged action that ran with watched values, else None. The record name
    is the tool's, or the one its declaration shares with other tools (`record`, 4.8.0)."""
    reads = row.get("reads") if isinstance(row.get("reads"), dict) else {}
    lg = reads.get("last_good")
    if not isinstance(lg, dict) or lg.get("ran") is not True or "key" not in lg:
        return None
    return (row.get("table_name") or "", lg.get("record") or row.get("door") or "", key_text(lg["key"]),
            {"action": row.get("id"), "values": lg.get("values") or {}, "at": lg.get("ran_at"), "by": lg.get("by") or ""})


def from_export(actions: list[dict], entries: list[dict]) -> dict:
    """{(table, tool, key text): record} from an export of the sealed log: the actions that ran with watched values, in
    the order they were recorded, less those a person flagged (entries of the sealed log of kind `last_good`; a withdrawn flag
    counts the run again)."""
    flagged: set = set()
    for e in sorted(entries, key=lambda e: int(e["seq"])):
        if e.get("kind") != "last_good" or not e.get("body"):
            continue
        b = json.loads(e["body"]) if isinstance(e["body"], str) else e["body"]
        (flagged.discard if b.get("withdrawn") else flagged.add)(b.get("action"))
    runs: dict = {}
    for row in actions:
        got = of_action(row)
        if got and row.get("id") not in flagged:
            runs.setdefault(got[:3], []).append(got[3])
    # the order of the runs is the order they ran in, as the hosted service folds them
    return {k: fold(sorted(v, key=lambda r: (str(r["at"]), int(r["action"])))) for k, v in runs.items()}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python -m splabs_gate.last_good export.ndjson")
        return 2
    from .log_seal import read_export
    with open(argv[0], encoding="utf-8") as f:
        data = read_export(f)
    data.pop("_keys", None)
    for account, d in data.items():
        for (table, tool, key), rec in sorted(from_export(list(d["actions"].values()), d["entries"]).items()):
            print(json.dumps({"account": account, "table": table, "record": KIND + tool, "key": json.loads(key), **rec},
                             ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
