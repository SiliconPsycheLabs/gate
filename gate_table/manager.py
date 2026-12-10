"""The action manager: the gate version 4. Every table says `"gate": 4`; the earlier engine is removed.

    rec, state = decide(table, {"tool": ..., "args": {...}}, view, state, translation)
    rec, state = ran(table, rec, view, state)
    state = release(table, rec, state)
    why, state = open_once(table, tool, args, by, view, state)
    why, state = close(table, tool, fields, by, state)
    rec = result(table, rec, value, view)
"""
from .manager_v4 import close, decide, last_good_now, open_once, ran, release, result, translate  # noqa: F401
