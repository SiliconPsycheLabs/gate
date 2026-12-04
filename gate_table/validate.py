"""Is this document a table the gate can read? (the gate version 4)

    problems(table) -> list of sentences, empty when the table can be read
    loads_table(text) -> the table, read from its JSON text; a key written twice in one object raises ValueError
    load_table(path)  -> the same, from a file
    duplicate_keys(text) -> where a key is written twice in one object, empty when none is

A table is read from its text with `loads_table`, never with a bare `json.loads`: JSON lets an object name the same
key twice and Python keeps the last one silently, so a container written twice (the second time with `write`) would
open what the first entry closes, and nobody reading the file would see it.

Only the form is checked (`gate_table.v4.engine.problems`). Whether a rule is the right one is answered by trying it
on the log, never here.
"""

import json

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


def problems(table):
    """What keeps a document from being a table of the gate version 4; empty when it is one. The earlier
    format (`doors`) is not read any more."""
    if not isinstance(table, dict) or table.get("gate") != 4:
        return ['a table of the gate says "gate": 4 and lists its "tools" (the earlier format is not read any more)']
    from .v4.engine import problems as problems_v4
    return problems_v4(table)
