"""The gate, version 4: the rules are a table, the software only reads it.

Nothing here knows a company, a product or a web framework. A table lists what an agent may do: for each tool, its
fields and the lines each value is compared with (equals, starts with, ends with, contains, a pattern with *, a number
range, a named list; allow, deny or ask, in order, everything closed until a line opens it). The engine reads the table
and gives every action one answer: it passes, it does not pass with a fixed reason, or it goes to a person. It reads
no shell, no query and no path for meaning, keeps no memory and never changes a value.

    v4/engine.py         the engine: tools, fields, lines, field checks, records the company sends, CEL for
                         relations, the way back (a tool's result) and plans of several actions
    v4/widen.py          what a wide line also lets through, said to the person who writes it
    v4/convert_table.py  a table written with folders, networks and readers, written as lines on the values
    manager.py           the action manager: decide, ran, release, open_once, close, result
    trial.py             a table tried on recorded actions
    view.py              how the gate reads the company's system: a connector, or the objects sent with an action
    validate.py          whether a document is a table of the gate version 4
    risk.py              what a table leaves open, with a level by a fixed rule; never part of a decision
    shape.py             the shape of an action, for the log
    redact.py            credentials taken out of what is stored about an action (the log), never out of the decision

`__version__` is the version of the engine.
"""

__version__ = "4.11.0"
