"""Last known good: for each thing an owner watches, the values of the last run that went through and that nobody
flagged (engine 4.7.0).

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
KIND = "last_good_"     # the records are read as `last_good_<tool>`


def key_text(key) -> str:
    """A key as it is stored and compared: its JSON form, so the text "12" and the number 12 are two keys."""
    return json.dumps(key, sort_keys=True, ensure_ascii=False, default=str)


def fold(runs: list[dict]) -> dict | None:
    """The record of one key from its runs, oldest first, the flagged ones already left out. A run is {"action": id of
    the action in the log, "values": {name: value}, "at": when it ran, "by": who confirmed it, "" when the rules let
    it through alone}. None when there is no run."""
    if not runs:
        return None
    known: dict = {}
    for r in runs:
        for n, v in (r.get("values") or {}).items():
            seen = known.setdefault(n, [])
            if v in seen:
                seen.remove(v)                   # a value seen again is the newest again
            seen.append(v)
            del seen[:-KNOWN_MAX]
    last = runs[-1]
    return {"last": dict(last.get("values") or {}), "known": known, "action": last.get("action"),
            "at": last.get("at"), "by": last.get("by") or "", "runs": len(runs)}


def add(record: dict | None, run: dict) -> dict:
    """The record after one more run: the same result as folding every run again, without reading them."""
    if not record:
        return fold([run])
    known = {n: list(v) for n, v in (record.get("known") or {}).items()}
    for n, v in (run.get("values") or {}).items():
        seen = known.setdefault(n, [])
        if v in seen:
            seen.remove(v)
        seen.append(v)
        del seen[:-KNOWN_MAX]
    return {"last": dict(run.get("values") or {}), "known": known, "action": run.get("action"), "at": run.get("at"),
            "by": run.get("by") or "", "runs": int(record.get("runs") or 0) + 1}


def changes(record: dict | None, values: dict) -> list[dict]:
    """For the person who is asked: what differs from the last run that went through, value by value. A watched value
    that is itself a set of parameters (a configuration) is compared parameter by parameter."""
    if not record:
        return [{"what": n, "was": None, "now": v, "note": "never done before"} for n, v in sorted(values.items())]
    out, last = [], record.get("last") or {}
    for n, now in sorted(values.items()):
        if n not in last:
            out.append({"what": n, "was": None, "now": now, "note": "not watched at the last run"})
            continue
        was = last[n]
        if isinstance(was, dict) and isinstance(now, dict):
            for k in sorted(set(was) | set(now)):
                if (k in was) != (k in now) or was.get(k) != now.get(k):
                    out.append({"what": f"{n}.{k}", "was": was[k] if k in was else "(not there)",
                                "now": now[k] if k in now else "(not there)"})
        elif was != now:
            out.append({"what": n, "was": was, "now": now})
    return out


def of_action(row: dict):
    """(table, tool, key text, run) of a logged action that ran with watched values, else None."""
    reads = row.get("reads") if isinstance(row.get("reads"), dict) else {}
    lg = reads.get("last_good")
    if not isinstance(lg, dict) or lg.get("ran") is not True or "key" not in lg:
        return None
    return (row.get("table_name") or "", row.get("door") or "", key_text(lg["key"]),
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
