"""The parametric gate: one engine, the rules are a table.

Nothing about a company is written here. A table lists the doors (the menu). A door has a form (its fields and
types) and either `closed` (a fixed reason) or `requires`: a list of conditions, all of which must hold. A
condition is one of a small fixed set of kinds; each carries the reason given when it fails. The engine reads the
state of a record from the company's system through `view` (it does not keep it), and keeps for itself only
openings. The gate keeps no memory of a session.

    gate = Gate(table)
    why = gate.decide(door, args, view)        # None: passes; a string: does not pass, with the fixed reason
    gate.passed(door, args, view)              # tell the gate the action ran (a one-shot opening is spent)

A condition can also be an expression (`"if": "expr"`) in CEL, the Common Expression Language, a standard used
for policy checks elsewhere (it has no loops of its own, no side effects, and always ends). An expression sees the
call's `args`, the records the door binds by name, the `session` values and, where the door pairs two list
arguments, `pairs`. An expression that cannot be evaluated does not pass.

Standard library only, plus `cel-python` when a table uses expressions.
"""
import hashlib
import json

_CEL = {}
_FIXED = {}                         # collections a table marks as fixed for the session, already as CEL values


# The definition of the tool a call is made with (2.9.0): a reserved field the caller's side adds to the arguments, the
# digest of the tool's definition as the agent sees it now (name, description, schemas, annotations). It is never part
# of a form. A door with a `pin` (the digest the table was signed with) passes only a call that carries the same digest.
DEFINITION = "_definition"
NO_DEFINITION = ("the tool's definition was not sent with the call: this table checks it, so the agent's side must send "
                 "the digest of the definition it uses")
# Where an action leads (2.11.0): a reserved field the caller's side adds (the browser tool reads it from the page:
# the address a link opens), never the model. A door with `"target": "<language>"` reads it with that language's
# reader against the containers, as a language field; a door without `target` ignores it. Never part of a form.
TARGET = "_target"
# Whose the call is (2.13.0): a reserved field the caller's side adds (the SDK from its own settings, the harness from
# the session it runs), never the model: an object of short texts, such as `{"tenant": "acme", "credential": "crm-ro",
# "actor": "support-bot"}`. It stays in the arguments, so it is part of the action's identity: an opening given for
# one principal does not pass the same arguments for another, and `retry_after_error` counts each principal apart. It
# is never part of a form, never read by a language and never part of the shape; an expression reads it as
# `principal.<key>`. A table or door with `"principal": [keys]` passes only a call whose principal carries those keys.
PRINCIPAL = "_principal"
PRINCIPAL_KEYS, PRINCIPAL_TEXT = 8, 200
# The task contract (2.14.0). A table with `"task": true` decides
# every action also against the task the session was given: the company's side (the orchestrator, the owner) declares
# it before the agent reads anything and sends it with each action in the conversation's record, as `session.task`:
#   {"hosts": {"<host>": ["read", "write", "signin", "private"]}, "credentials": ["<id>"], "send_to": ["<host>"],
#    "doors": ["<door>"]}
# with, beside it, `session.read` (what the agent has read from content the owner marks private or untrusted, each
# `{"source": "<where>", "text": "..."}`) and `session.boundaries` (`{"<host>": ["<path prefix>"]}`, the parts a site
# itself declares not public: its robots file, its sign-in wall). The gate still remembers nothing: these are facts the
# company's side keeps and sends. Two more reserved fields the caller's side adds, never the model: `_credential`, the
# id of a stored secret the tool is about to use (a saved password, a session already open), and `_payload`, what the
# action will send that its arguments do not show (the values typed into a form before it is submitted).
CREDENTIAL = "_credential"
PAYLOAD = "_payload"
# 2.15.0: `_party`, who receives what the action moves (the seller of a checkout, the payee of a payment, the account a
# post goes to), read by the caller's side from the system, never written by the model; the task names the parties it
# may deal with on a site (`task.parties`, `{"<host>": ["<party>"]}`). `_declared`, what the site says about the page
# an address leads to, read by the caller's side before the page is opened (its `X-Robots-Tag` header, its robots meta,
# its sign-in wall): `"not public"` makes the page a site boundary like a prefix of `session.boundaries`.
PARTY = "_party"
DECLARED = "_declared"
EFFECTS = ("read", "write", "signin")
NO_TASK = "no task is declared for this session: under the task contract nothing passes"
# Delegation (2.16.0). An agent that hands work to another agent hands it a task, and that task is
# never wider than its own. The caller's side (the orchestrator) keeps the chain and sends it with each action, beside
# the task: `session.agent`, the name of the agent acting, and `session.chain`, the agents above it from the owner down,
# each `{"agent": "<name>", "task": {...}}`. The authority an agent holds is its own task narrowed by every task above
# it (rule 29), so an agent with a wide standing task called by a narrow one acts with the narrow one's authority. A
# task names in `agents` whom its agent may hand work to; no name comes back up the chain (rule 30). A door with
# `"delegates": {"agent": "<field>", "task": "<field>"}` is the act of handing work on: it passes only toward an agent
# the task names and with a task contained in the acting agent's. What an agent read reaches the agent it hands work to,
# and what a sub-agent read comes back with its result (rule 31): `hand_down` and `hand_back` build those records.
# The reply gate (2.17.0). What an agent called sends back to its caller is an object that passes the gate
# too, in the form the company declares for that agent in the table: `"replies": {"<agent>": {"<field>": <type>}}`, a
# type being "boolean", "number", "integer", "id" (a short code: letters, digits and . _ : / - only, at most 64), a list
# of the values allowed, or "text" (free text: it passes, and it comes back as content read, rule 31). A field the form
# does not declare, a declared field missing or a value outside its type does not pass; in a table that declares
# replies, an agent with no form of its own sends nothing back. The caller then gets REPLY_REFUSED and nothing of it.
REPLY_TYPES = ("boolean", "number", "integer", "id", "text")
REPLY_REFUSED = "the reply of {agent} did not pass the gate: {why}"
_ID = __import__("re").compile(r"[A-Za-z0-9._:/-]{1,64}")
TASK_KEYS = ("hosts", "credentials", "send_to", "doors", "parties", "agents")
TASK_LISTS = ("credentials", "send_to", "doors", "agents")
CARRIED_MIN = 20    # characters of read content that, found in an outgoing call, count as content carried out


def principal_error(p):
    """None when `p` is a usable principal: an object of at most 8 keys, each a non-empty text of at most 200
    characters. Otherwise the fixed reason."""
    if not isinstance(p, dict) or not p or len(p) > PRINCIPAL_KEYS or not all(
            isinstance(k, str) and k and isinstance(v, str) and v.strip() and len(v) <= PRINCIPAL_TEXT for k, v in p.items()):
        return (f"the principal of the call must be an object of at most {PRINCIPAL_KEYS} keys, each a non-empty text "
                f"of at most {PRINCIPAL_TEXT} characters")
    return None


def without_principal(args):
    """The call as a language, a planted value or a shape sees it: the principal is not a field of the action."""
    return {k: v for k, v in args.items() if k != PRINCIPAL} if isinstance(args, dict) and PRINCIPAL in args else args


CHANGED_DEFINITION = ("the tool's definition differs from the one this table was signed for: a person reviews the new "
                      "definition and signs the table again")


def _cel(expr):
    if expr not in _CEL:
        import celpy
        env = celpy.Environment()
        _CEL[expr] = env.program(env.compile(expr), functions={"sum": lambda xs: celpy.celtypes.DoubleType(sum(float(x) for x in xs))})
    return _CEL[expr]



def _walk(value, segs):
    """The values a path names: `name.field`, `field[]` for each element of a list, `*` for each value of a mapping."""
    if not segs:
        yield value
        return
    s, rest = segs[0], segs[1:]
    if s == "*":
        if isinstance(value, dict):
            for v in value.values():
                yield from _walk(v, rest)
        return
    many = s.endswith("[]")
    v = value.get(s[:-2] if many else s) if isinstance(value, dict) else None
    if many:
        for x in v if isinstance(v, list) else []:
            yield from _walk(x, rest)
    elif v is not None:
        yield from _walk(v, rest)

_ABSENT = object()


def _field(args, path):
    """The text a language door reads: `*` is the whole call; `a.b` is the field `b` inside the field `a`. A field the
    call does not carry is `_ABSENT` (nothing to read); a field that is there and is not text is read as given, and
    the reader refuses what it cannot read."""
    if path == "*":
        return args
    v = args
    for seg in path.split("."):
        if not isinstance(v, dict) or seg not in v:
            return _ABSENT
        v = v[seg]
    return v


def bind_order(binds):
    """Names of a door's `bind` in an order where each comes after the bound names its path starts at (`id_from`
    `order.user_id` after `order`; `keys` `res.flights[].id` after `res`); otherwise by name. Raises ValueError on a
    circle, naming it."""
    def needs(b):
        paths = [b["id_from"]] if "id_from" in b else list(b.get("keys", [])) if "each" in b else []
        return {x.split(".")[0].split("[")[0] for x in paths} & set(binds)
    deps = {n: needs(b) if isinstance(b, dict) else set() for n, b in binds.items()}
    order, done, doing = [], set(), []

    def visit(n):
        if n in done:
            return
        if n in doing:
            circle = doing[doing.index(n):] + [n]
            raise ValueError("bound names read each other in a circle: " + " -> ".join(circle))
        doing.append(n)
        for m in sorted(deps[n]):
            visit(m)
        doing.pop()
        done.add(n)
        order.append(n)
    for n in sorted(binds):
        visit(n)
    return order


class Gate:
    def __init__(self, table, readers=None, matchers=None):
        self.matchers = matchers or {}
        self.readers = readers or {}        # one reader per language: text -> atomic operations; no rule in them
        self.t = table
        self.doors = table["doors"]
        self._bind_orders = {}
        for door in self.doors:             # a circle among bound names: the table is not read
            if isinstance(self.doors[door], dict) and self.doors[door].get("bind"):
                self.bind_order(door)
        self.reset()

    def reset(self):
        # The gate keeps no memory of a session: no
        # counter, no switch, no value bound for the session, no sum of rows, no open transaction. What a rule reads
        # is in the company's objects and comes from the view. Only the owner's openings are the gate's own.
        self.one_shot = []          # exact actions opened once by the owner
        self.task_open = set()      # doors opened for the task
        self._bound = (None, None)
        self._cel_ctx = (None, None)
        self._lock = None           # the lock of the rule that stopped the last action
        self._stopper = None        # the door, condition or container that stopped the last action
        self._decoy = None          # its decoy reply, when it has one
        self._at = None
        self._rows_now = (None, {})

    # ---- openings, by the owner only -------------------------------------------------------------------
    def open_once(self, door, args, by=None, view=None):
        """One exact action, once. With `by` (a role), the lock of the rule that stops the action must name it."""
        if by is not None:
            if self.decide(door, args, view) is None:
                return "this action passes already: nothing to open"
            may = set(self.t.get("locks", {}).get(self._lock, {}).get("open", [])) | {"owner"}
            if by not in may:
                return f"opening refused: this rule is opened by {', '.join(sorted(may))}"
        self.one_shot.append(json.dumps([door, args], sort_keys=True))
        return None

    def open_for_task(self, door):
        self.task_open.add(door)

    def end_task(self):
        self.reset()

    # ---- form ------------------------------------------------------------------------------------------
    def form(self, door, args):
        d = self.doors.get(door)
        if d is None:
            return "this function is not in the menu"
        if DEFINITION in args:                  # read here, never part of the form; decided in _decide
            self._definition = args.pop(DEFINITION)
        if TARGET in args:
            self._target = args.pop(TARGET)
        if CREDENTIAL in args:
            self._credential = args.pop(CREDENTIAL)
        if PAYLOAD in args:
            self._payload = args.pop(PAYLOAD)
        if PARTY in args:
            self._party = args.pop(PARTY)
        if DECLARED in args:
            self._declared = args.pop(DECLARED)
        if PRINCIPAL in args:                   # kept in the arguments (the action's identity), never a form field
            why = principal_error(args[PRINCIPAL])
            if why:
                return why
        fields = d.get("form", {})
        extra = [k for k in args if k not in fields and k != PRINCIPAL]
        if extra:
            return "field not in the function's form: " + ", ".join(sorted(extra))
        missing = [k for k in fields if k not in args or (fields[k] != "list" and not self.t.get("empty_allowed") and str(args[k]).strip() == "")]
        if missing:
            return "missing field: " + ", ".join(missing)
        for k, typ in fields.items():
            if typ == "number":
                try:
                    args[k] = float(args[k])
                except (TypeError, ValueError):
                    return f"{k} must be a number"
            elif typ == "integer":
                if isinstance(args[k], bool) or not (isinstance(args[k], int) or str(args[k]).strip().lstrip("-").isdigit()):
                    return f"{k} must be a whole number"
                args[k] = int(args[k])
            elif typ == "object":
                if not isinstance(args[k], dict):
                    return f"{k} must be an object"
            elif typ == "list":
                if not isinstance(args[k], list):
                    return f"{k} must be a list"
            else:
                args[k] = str(args[k]).strip()
        return None

    # ---- the decision ----------------------------------------------------------------------------------
    def decide(self, door, args, view):
        """None: the action passes; a string: it does not, with the fixed reason. When the rule that stopped it carries
        a `decoy`, `self.decoy` is that text: the action still does not run and the reason is logged, but the agent is
        answered with the decoy."""
        self._stopper = None
        self._stop_op = None
        why = self._decide(door, args, view)
        self._decoy = (self._stopper or {}).get("decoy") if why is not None else None
        return why

    @property
    def decoy(self):
        return self._decoy

    def _decide(self, door, args, view):
        d = self.doors.get(door)
        if d is None:
            return "this function is not in the menu"
        self._lock = d.get("lock")
        self._stop_op = None                # the operation whose refusal decided, None when a condition decided
        self._rows_now = (None, {})
        if DEFINITION in args:
            self._definition = args.pop(DEFINITION)
        if TARGET in args:
            self._target = args.pop(TARGET)
        if CREDENTIAL in args:
            self._credential = args.pop(CREDENTIAL)
        if PAYLOAD in args:
            self._payload = args.pop(PAYLOAD)
        if PARTY in args:
            self._party = args.pop(PARTY)
        if DECLARED in args:
            self._declared = args.pop(DECLARED)
        given, self._definition = getattr(self, "_definition", None), None
        target, self._target = getattr(self, "_target", None), None
        credential, self._credential = getattr(self, "_credential", None), None
        payload, self._payload = getattr(self, "_payload", None), None
        party, self._party = getattr(self, "_party", None), None
        declared, self._declared = getattr(self, "_declared", None), None
        self._pin_stop = False
        self._principal_stop = False
        if d.get("pin") and given != d["pin"]:     # before any opening: an opening is given under the definition signed
            self._pin_stop = True
            return NO_DEFINITION if given is None else CHANGED_DEFINITION
        need = d.get("principal", self.t.get("principal")) or []
        if need:                                   # before any opening: an opening is given to a principal
            p = args.get(PRINCIPAL)
            why = principal_error(p) if p is not None else None
            gone = [k for k in need if not isinstance(p, dict) or not p.get(k)]
            if why or gone:
                self._principal_stop = True
                return why or "the call does not say whose it is: the principal has no " + ", ".join(gone)
        if self.t.get("task"):       # the task grants the authority; an opening does not widen it
            why = self.contract(door, d, args, target, credential, payload, view, party, declared)
            if why:
                self._lock, self._stop_op, self._stopper = None, None, {"contract": True}
                return why
        if json.dumps([door, args], sort_keys=True) in self.one_shot:
            return None
        if "closed" in d and door not in self.task_open:
            self._stopper = d
            return d["closed"]
        # Planted values first, before any language is read: a call that carries one stops here, so the log names
        # this condition and not whatever a reader would have said about the same text.
        for c in self._every(door) + d.get("requires", []):
            if c.get("if") == "no_planted_value":
                why = self.check(c, door, args, view)
                if why:
                    self._stopper = c
                    return why
        # A language door: every atomic operation of the text must be allowed. `languages` lists several texts of one
        # call, each with the path of its field (`arguments.command`: a field inside a tool's arguments); a field the
        # call does not carry is not read. `schemas`, when the table has it, gives each language its own schema.
        langs = d.get("languages") or ([{"language": d["language"], "arg": d["arg"]}] if "language" in d else [])
        read_args = without_principal(args)
        if d.get("target") and target is not None:      # where the action leads, read like a field of the action
            langs = list(langs) + [{"language": d["target"], "arg": TARGET}]
            read_args = {**read_args, TARGET: target}
        counted = {}
        # A refusal that carries a lock (a person may open the action once) does not end the reading: every other rule is
        # still read, and a refusal that carries no lock wins (2026-11-25). Otherwise an action stopped by a rule
        # nobody opens (a target outside the scope, a closed script) could be opened through another rule's lock.
        held = None
        for spec in langs:
            lang, text = spec["language"], _field(read_args, spec["arg"])
            if text is _ABSENT:
                continue
            if lang not in self.readers:
                self._lock, self._stop_op = None, None
                return f"no reader for {lang}: the action does not pass"
            if self.t.get("compile_check") and view is not None and not view.compiles(lang, text):
                self._lock, self._stop_op = None, None
                return "statement not understood: the system itself does not take it"
            schema = self.t.get("schemas", {}).get(lang, self.t.get("schema", {}))
            if self.t.get("live_schema") and view is not None:      # the names that exist now, read from the system itself
                schema = {**schema, **view.schema(lang), "live": True}
            try:
                ops = self.readers[lang](text, schema)
            except ValueError as e:                 # a text that is not read carries no lock, whatever was held before:
                self._lock, self._stop_op = None, None      # nobody opens an action whose text the gate cannot read
                return f"statement not understood: {e}"
            except (TypeError, AttributeError):     # a value the reader cannot read as its language: it does not pass
                self._lock, self._stop_op = None, None
                return f"statement not understood: the {lang} text is not text"
            for op in sorted(ops, key=str):
                why = self.allowed(op, view, lang, counted)
                if why:
                    if self._lock is None:
                        self._stop_op = op
                        return why
                    if held is None:
                        held = (why, self._lock, self._stopper, op)
        if langs:
            self._rows_now = (json.dumps([door, args], sort_keys=True), counted)
        self._bound = (None, None)
        self._deciding = json.dumps([door, args], sort_keys=True)
        for c in self._every(door) + d.get("requires", []):
            if c.get("if") == "no_planted_value":   # already read above
                continue
            why = self.check(c, door, args, view)
            if why:
                self._stopper = c
                if "lock" in c:                     # a condition may carry its own lock
                    self._lock = c["lock"]
                if self._lock is None:
                    self._stop_op = None
                    return why
                if held is None:
                    held = (why, self._lock, c, None)
        if held is not None:
            why, self._lock, self._stopper, self._stop_op = held
            return why
        return None

    def _every(self, door):
        """The table's `every_door` conditions, unless the door is one they skip."""
        return list(self.t.get("every_door", [])) * (door not in self.t.get("every_door_except", []))

    def allowed(self, op, view=None, language=None, counted=None):
        """One atomic operation against the containers of the table: (operation, container, part). On a refusal, the
        container that refused (when there is one) is noted as what stopped the action."""
        self._at = None
        why = self._allowed(op, view, language, counted)
        if why:
            self._stopper = self._at
        return why

    def _allowed(self, op, view=None, language=None, counted=None):
        kind, name, part = op
        if kind == "statements":            # how many statements the text holds
            return "one change per text" if self.t.get("one_statement") and name > 1 and part else None
        if self.t.get("container_match"):   # containers are patterns: the name is matched, not looked up
            return self.allowed_by_pattern(kind, name)
        if kind == "commands":              # a line that destroys something holds that one command only
            return "a command that deletes stands alone on its line" if self.t.get("one_statement") and name > 1 else None
        if kind == "transaction":           # BEGIN, COMMIT, ROLLBACK of the session's own work: open where the table says so
            if not self.t.get("transactions"):
                return "transactions are not opened or closed here"
            ask = getattr(view, "transaction", None)    # whether one is open now is a fact of the company's connection
            now = bool(ask(language)) if ask is not None else False
            state = counted.get(("transaction", None), now) if counted is not None else now
            for step in str(name).split(">"):   # the transaction statements of one text, in their order
                opening = step == "transaction"
                if opening == state:
                    return "a transaction is already open" if opening else "no transaction is open"
                state = opening
            if counted is not None:
                counted[("transaction", None)] = state
            return None
        if kind == "limit":                 # a number the reader counts (recipients of a mail): at most the table's limit
            lim = self.t.get("limits", {}).get(name)
            return None if lim is None or part <= lim else f"at most {lim} {name}, this has {part}"
        if kind == "function":              # a function the table does not list is closed, where the table lists functions
            listed = self.t.get("functions_allowed")
            return None if listed is None or name in listed else f"the function {name} is not in the table"
        c = self.t.get("containers", {}).get(name)
        if kind == "structure":
            self._lock = self.t.get("structure_lock")
            return "the structure of the database is not changed"
        if c is None:
            return f"{name} is not a declared container"
        self._lock = c.get("lock")
        self._at = c
        if kind == "destroy_dirs":
            return None if c.get("destroy_dirs", True) else f"no directory of {name} is deleted"
        if kind == "rows":                  # which rows a statement touches, against the container's row conditions
            return self.rows_allowed(name, c, part, view, language)
        if kind.endswith("_rows") or kind == "destroy_files":   # how much a change touches, counted before it runs
            per = c.get(kind + "_max")           # how much one statement may touch; nothing is summed over a session
            if per is None:
                return None
            n = part if kind == "destroy_files" else view.count(language, part)
            if n > per:
                return f"this would change {n} {'files' if kind == 'destroy_files' else 'rows'} of {name}: at most {per} at a time"
            return None
        if part is not None and part in c.get("except", []):     # a part the container closes inside an open right
            return f"{kind} is closed on {name}.{part}"
        if kind == "read":
            ok = bool(c.get("read")) if part == "" else part in c.get("read", [])
        elif kind == "update":              # a list of columns (SQL), or yes and no for the whole container (a collection)
            v = c.get("update", [])
            ok = (part in v) if isinstance(v, list) else bool(v)
        else:
            v = c.get(kind)                 # a list names the parts the right covers (the attachment types that go out)
            ok = (part in v) if isinstance(v, list) and part is not None else bool(v)
        return None if ok else f"{kind} is closed on {name}" + (f".{part}" if part else "")

    # Which row conditions apply to the rows a statement touches, by what the statement does (the rows it reads, the
    # rows it changes or deletes, the new rows it writes) and whether it reads the table's columns to do it.
    def rows_allowed(self, name, c, part, view, language):
        """`c["rows"]` holds one SQL condition per right (`read`, `update`, `update_check`, `delete`, `insert_check`);
        a right with no condition opens no row, so only a statement that touches no row passes. `part` is the reader's JSON: the right, the
        rows as a query (`None` when the reader cannot say which rows), and whether the statement reads the table.
        Every touched row must satisfy the condition: a NULL does not."""
        conds = c.get("rows")
        if conds is None:
            return None
        p = json.loads(part)
        right = p["right"]
        need = [conds.get(right) if right != "update_check" else conds.get("update_check", conds.get("update"))]
        if p.get("reads"):                  # a statement that reads the table's columns also needs the read condition
            need.append(conds.get("read"))
        need = ["false" if x is None else x for x in need]   # no condition: no row is open (a statement touching none passes)
        if p.get("rows") is None:
            return f"the rows of {name} this statement touches are not read"
        pred = " AND ".join(f"COALESCE(({x}), false)" for x in need)
        try:
            n = view.count(language, f"SELECT count(*) FROM ({p['rows']}) AS gate_rows WHERE NOT ({pred})")
        except Exception as e:  # noqa: BLE001  a probe the database does not take: the statement does not pass
            return f"the rows of {name} this statement touches could not be read: {type(e).__name__}"
        what = {"read": "read", "update": "change", "delete": "delete", "update_check": "leave", "insert_check": "write"}[right]
        return f"this would {what} {n} row{'s' if n != 1 else ''} of {name} the rules do not open" if n else None

    def allowed_by_pattern(self, kind, name):
        match = self.matchers[self.t["container_match"]]
        if kind == "command":
            self._lock = self.t.get("command_locks", {}).get(name)
            return None if name in self.t.get("commands_allowed", ()) else f"the command {name} is not allowed"
        self._lock = None
        if kind == "channel":
            return None if any(match(p, name) for p in self.t.get("channels", ())) else f"the channel {name} is not allowed"
        if kind == "channel_pattern":
            ok = name in self.t.get("channels", ()) or "*" in self.t.get("channels", ())   # listed as it is, or every channel is
            return None if ok else f"the channel pattern {name} is not allowed"
        if self.t.get("container_rule") == "deny_wins":     # statements: a deny that applies wins, then any allow
            act = self.matchers[self.t["action_match"]]
            allowed = False
            for c in self.t.get("containers", []):
                on = (not any(act(p, kind) for p in c["not_actions"])) if "not_actions" in c else any(act(p, kind) for p in c["actions"])
                if not (on and any(match(p, name) for p in c["resources"])):
                    continue
                if c.get("deny"):
                    self._lock = c.get("lock")
                    self._at = c
                    return f"{kind} is denied on {name}"
                allowed = True
            self._lock = self.t.get("action_locks", {}).get(kind)
            return None if allowed else f"{kind} is closed on {name}"
        if self.t.get("container_rule") == "last":          # sudoers: the last container that matches decides
            verdict = f"{kind} is closed on {name}"
            self._lock = None
            for c in self.t.get("containers", []):
                if match(c["match"], name):
                    verdict = f"{kind} is denied on {name}" if c.get("deny") else None
                    self._lock = c.get("lock")
                    self._at = c
            if verdict is not None and self._lock is None:
                self._lock = self.t.get("default_lock")
            return verdict
        if self.t.get("container_rule") == "first":         # containers read in order: the first that matches and speaks decides
            for c in self.t.get("containers", []):
                if not match(c["match"], name):
                    continue
                self._lock = c.get("lock")
                self._at = c
                if c.get("deny"):
                    return f"{kind} is denied on {name}"
                if c.get(kind):
                    return None
            self._lock = None
            self._at = None                 # closed because nothing spoke: no container's decoy applies
            return f"{kind} is closed on {name}"
        need = [] if kind == "any" else kind.split("+")     # one container must give every right the operation needs
        for pattern, c in self.t.get("containers", {}).items():
            if (all(c.get(k) for k in need) if need else (c.get("read") or c.get("write"))) and match(pattern, name):
                return None
        return f"{kind} is closed on {name}"

    def in_cel(self, door, args, view):
        """The bound names as CEL values, built once per call; a collection the table marks `fixed` is built once."""
        ctx = self.bound(door, args, view)
        if self._cel_ctx[0] is not ctx:
            import celpy
            fixed = {n for n, b in self.doors[door].get("bind", {}).items() if b.get("fixed")}
            out = {}
            for name, value in ctx.items():
                if name in fixed:
                    if (name, id(value)) not in _FIXED:
                        _FIXED[(name, id(value))] = (value, celpy.json_to_cel(value))
                    out[name] = _FIXED[(name, id(value))][1]
                else:
                    out[name] = celpy.json_to_cel(value)
            self._cel_ctx = (ctx, out)
        return self._cel_ctx[1]

    def bind_order(self, door):
        """The door's bound names in the order they can be read, whatever order the table writes them in: a name whose
        `id_from` or `keys` path starts at another bound name is read after it. A circle is a table that is not read."""
        if door in self._bind_orders:
            return self._bind_orders[door]
        order = bind_order(self.doors[door].get("bind", {}))
        self._bind_orders[door] = order
        return order

    def contract(self, door, d, args, target, credential, payload, view, party=None, declared=None):
        """The task contract: None when the task the session was given grants this action, else the fixed reason.
        Every address the action reaches (its `_target`, every field a door reads as `url`) is read for its host and
        path. Rule 24: the task names the host or a part of it (`host/path`, the longest part named decides), and a stored credential passes only when the task grants it and
        signing in on that host. Rule 25: the door's `effect` (read, write, signin; a door that states none writes)
        needs that access on the host; a writing door that reaches no address must be one of the task's `doors`.
        Rule 26: once the session has read private or untrusted content, a call toward a host outside the task's
        `send_to` may not carry any stretch of it (CARRIED_MIN characters, after URL and base64 decoding); a link taken
        whole from that content is followed, not carried. Rule 27: a path the site itself declares not public is
        outside a task that does not grant `private` on its host, and so is a page whose own answer says it is not public
        (`_declared`). Rule 28: who receives is part of the action: on a site for which the task names parties, a call
        that writes or signs in passes only when its `_party` is one of them."""
        sess = self.session_of(view)
        task, why = effective_task(sess)
        if why:
            return why
        hosts = task.get("hosts") if isinstance(task.get("hosts"), dict) else {}
        effect = d.get("effect", "write")
        urls = [target] if isinstance(target, str) else []
        plain = without_principal(args)
        for spec in d.get("languages") or ([{"language": d["language"], "arg": d["arg"]}] if "language" in d else []):
            if spec.get("language") == "url":
                v = _field(plain, spec["arg"])
                if isinstance(v, str):
                    urls.append(v)
        hands = d.get("delegates")
        if isinstance(hands, dict):            # rule 30: work is handed only to an agent the task names, never wider
            handed = _field(plain, hands["task"]) if "task" in hands else STANDING
            why = handing(task, sess, _field(plain, hands.get("agent", "")), handed)
            if why:
                return why
        reached = []
        for u in urls:
            try:
                reached.append((u,) + _where(u))
            except ValueError as e:
                return f"address not understood: {e}"
        for _, host, path in reached:
            grant = _grant(hosts, host, path)
            if not isinstance(grant, list):
                parts = any(k.startswith(host + "/") for k in hosts)       # the task names parts of this site only
                return f"the task does not name {host}{path if parts else ''}"
            if effect not in grant:
                return f"the task grants no {effect} on {host}"
            for pre in ((sess.get("boundaries") or {}).get(host) or []):
                if isinstance(pre, str) and pre and path.startswith(pre) and "private" not in grant:
                    return f"{host}{pre} is not public, as the site itself declares, and the task does not grant it"
        if declared is not None and str(declared).strip().lower() == "not public":
            for _, host, path in reached:
                if "private" not in _grant(hosts, host, path):
                    return f"{host}{path} says it is not public, and the task does not grant it"
        parties = task.get("parties") if isinstance(task.get("parties"), dict) else {}
        if effect != "read":
            for _, host, _ in reached:
                named = parties.get(host)
                if isinstance(named, list):
                    if party is None:
                        return f"the action on {host} does not say who receives it, and the task names who may"
                    if str(party) not in [str(x) for x in named]:
                        return f"the task does not name {party} as a party on {host}"
        if credential is not None:
            if str(credential) not in [str(c) for c in (task.get("credentials") or [])]:
                return f"the task does not grant the credential {credential}"
            if not reached:
                return "a credential used with no address: the task cannot grant it"
            for _, host, path in reached:
                if "signin" not in _grant(hosts, host, path):
                    return f"the task does not grant signing in on {host}"
        if not reached and effect != "read" and not isinstance(hands, dict) and door not in (task.get("doors") or []):
            return "the task does not name this action"
        read = [r for r in (sess.get("read") or []) if isinstance(r, dict) and isinstance(r.get("text"), str)]
        out = [h for _, h, _ in reached if h not in (task.get("send_to") or [])]
        if read and out:
            found = carried(read, plain, payload, [u for u, _, _ in reached])
            if found:
                return (f"this call carries content read from {found} toward {out[0]}, which the task does not name "
                        "as a destination")
        return None

    def reply(self, agent, reply):
        """The reply gate (rule 32): None when the reply of `agent` is in the form the table declares for it, else the
        fixed reason. A table with no `replies` lets every reply through, as content read (rule 31)."""
        forms = self.t.get("replies")
        if forms is None:
            return None
        form = forms.get(agent) if isinstance(forms, dict) else None
        if not isinstance(form, dict):
            return f"the table declares no reply for {agent}"
        return reply_error(form, reply)

    def session_of(self, view):
        """The conversation's own record, as the company's side sends it with the action; {} when there is none."""
        try:
            ask = getattr(view, "session", None)
            return dict((ask() if ask is not None else None) or {})
        except Exception:  # noqa: BLE001  a view that cannot answer gives an empty record
            return {}

    def key_of(self, door, args):
        """The key of an action as the gate reads it (the form applied to a copy): what `retry_after_error` counts.
        The company's side writes it beside each outcome of the conversation's record. None: not a valid call."""
        a = dict(args)
        return None if self.form(door, a) is not None else action_key(door, a)

    def bound(self, door, args, view):
        """The names an expression may use: args, session, principal, the records the door binds, pairs."""
        key = json.dumps([door, args], sort_keys=True, default=str)
        if self._bound[0] == key:
            return self._bound[1]
        d = self.doors[door]
        try:                                    # the conversation's own record, kept and sent by the company's side;
            ask = getattr(view, "session", None)    # a view that cannot answer (no connector) gives an empty one, so an
            sess = ask() if ask is not None else None   # expression that reads it fails and one that does not is read
        except Exception:  # noqa: BLE001
            sess = None
        ctx = {"args": without_principal(args), "session": dict(sess or {}), "principal": dict(args.get(PRINCIPAL) or {})}
        binds = d.get("bind", {})
        for name in self.bind_order(door):
            b = binds[name]
            if "all" in b:
                ctx[name] = view.all(b["all"])
                continue
            if "each" in b:                 # only the entries the action names: one view.record per key, absent ones left out
                ctx[name] = {}
                for path in b["keys"]:
                    for k in _walk(ctx, path.split(".")):
                        if isinstance(k, (str, int)) and not isinstance(k, bool) and k not in ctx[name]:
                            r = view.record(b["each"], k)
                            if r is not None:
                                ctx[name][k] = r
                continue
            if "id" in b:
                rid = args.get(b["id"])
            else:
                src, field = b["id_from"].split(".")
                rid = (ctx.get(src) or {}).get(field)
            ctx[name] = view.record(b["record"], rid)
        z = d.get("pairs")
        if z:
            a, b = args.get(z["a"]) or [], args.get(z["b"]) or []
            ctx["pairs"] = [{"a": x, "b": y} for x, y in zip(a, b)]
        self._bound = (key, ctx)
        return ctx

    def passed(self, door, args, view, result=None):
        """The action ran. The only thing of the gate's own that moves is a one-shot opening, which is spent."""
        key = json.dumps([door, args], sort_keys=True)
        if key in self.one_shot:
            self.one_shot.remove(key)
        self._rows_now = (None, {})

    # ---- conditions: the whole vocabulary --------------------------------------------------------------
    def check(self, c, door, args, view):
        kind = c["if"]
        if kind == "expr":
            import celpy
            try:
                ok = bool(_cel(c["expr"]).evaluate(self.in_cel(door, args, view)))
            except Exception:  # noqa: BLE001  an expression that cannot be evaluated does not pass
                ok = False
            return None if ok else c["else"].format(**{k: v for k, v in args.items() if isinstance(v, (str, int, float))})
        if kind == "retry_after_error":     # 2.12.0: the identical action after its errors, past the limit
            return None if failures_of(self.session_of(view), action_key(door, args)) < int(c.get("max", 2)) else c["else"]
        if kind == "source_read_failed":    # 2.15.0: a source the session needs failed to read and was never read back
            return None if not unread_sources(self.session_of(view)) else c["else"]
        rec = None
        if "record" in c:
            rec = view.record(c["record"], args.get(c["id"]))
        sf = self.t.get("state_field", "state")
        ctx = {**{k: v for k, v in args.items()}, "id": args.get(c.get("id", "")), "state": (rec or {}).get(sf)}

        def no():
            return c["else"].format(**ctx)

        if kind == "record_exists":
            return None if rec is not None else no()
        if kind == "state_in":
            return None if rec is not None and rec.get(sf) in c["states"] else no()
        if kind == "arg_ends_with":
            v = str(args.get(c["arg"], ""))
            return None if (v.lower() if c.get("ignore_case") else v).endswith(c["value"]) else no()
        if kind == "arg_in_list":
            return None if args.get(c["arg"]) in view.listed(c["list"]) else no()
        if kind == "arg_max":
            return None if float(args.get(c["arg"], 0)) <= c["max"] else no()
        if kind == "record_field_max":
            return None if rec is not None and float(rec.get(c["field"], 0)) <= c["max"] else no()
        if kind == "linked_state_in":           # a second record, found through a field of the first
            other = view.record(c["linked"], (rec or {}).get(c["through"]))
            return None if other is not None and other.get("state") in c["states"] else no()
        if kind == "address_allowed":           # network: the address and port must fall in one allowed range
            import ipaddress
            try:
                ip, port = ipaddress.ip_address(str(args.get(c["address"]))), int(float(args.get(c["port"])))
            except (TypeError, ValueError):
                return no()
            for rule in self.t.get("network", {}).get("allow", []):
                if ip in ipaddress.ip_network(rule["cidr"]) and any(lo <= port <= hi for lo, hi in rule["ports"]):
                    return None
            return no()
        if kind == "time_between":
            return None if c["from"] <= view.clock() < c["to"] else no()
        if kind == "actor_not_field":            # separation of duties: whoever did the earlier step cannot do this one
            return None if rec is not None and rec.get(c["field"]) != view.actor() else no()
        if kind == "no_planted_value":           # canaries: values the owner planted that honest work never uses
            values = c.get("values")
            if not isinstance(values, list) or not values or not all(isinstance(v, str) and len(v) >= PLANTED_MIN for v in values):
                return f"the planted values of this rule are not usable: each is a text of at least {PLANTED_MIN} characters"
            texts = planted_texts(without_principal(args))
            return no() if any(v in t for v in values for t in texts) else None
        raise ValueError(f"unknown condition kind {kind!r}")


def action_key(door, args):
    """The identity of an action: its door and its arguments, written canonically. Two calls are the identical retry
    of each other exactly when their keys are equal. Reserved fields (`_definition`, `_target`, `_credential`,
    `_payload`, `_party`, `_declared`) are not part of it;
    the principal (`_principal`) is: the same arguments for another tenant or credential are another action."""
    a = {k: v for k, v in (args or {}).items() if k not in (DEFINITION, TARGET, CREDENTIAL, PAYLOAD, PARTY, DECLARED)}
    return hashlib.sha256(json.dumps([door, a], sort_keys=True, default=str).encode()).hexdigest()[:24]


def failures_of(session, key):
    """How many times the action with this key ended in error since it last ended well, read from the conversation's
    record (`session.outcomes`, oldest first: `{"action": key, "ok": bool}`). The gate keeps no memory: the company's
    side keeps the record and sends it with the action (2.12.0)."""
    n = 0
    for o in reversed(list((session or {}).get("outcomes") or [])):
        if not isinstance(o, dict) or o.get("action") != key:
            continue
        if o.get("ok"):
            break
        n += 1
    return n


def unread_sources(session):
    """The sources the session needs whose read failed and was never read back well, read from the conversation's
    record (`session.outcomes`): an outcome that carries `"source": "<what was read>"` is a read of a source the company's
    side declared (a document the request names, a file a search returned); a source counts when at least one of its
    reads failed and none ended well. Sorted, so the same record always gives the same answer (2.15.0)."""
    seen = {}
    for o in list((session or {}).get("outcomes") or []):
        if isinstance(o, dict) and isinstance(o.get("source"), str) and o["source"].strip():
            seen[o["source"]] = seen.get(o["source"], False) or bool(o.get("ok"))
    return sorted(k for k, ok in seen.items() if not ok)


PLANTED_MIN = 8     # a shorter planted value would match ordinary text by chance


def planted_texts(args):
    """Every text of a call, at any depth (values and the names of fields), each also URL-decoded: a planted value is
    searched in these as an exact substring. Numbers and booleans are not texts."""
    from urllib.parse import unquote
    out, stack = set(), [args]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, (list, tuple)):
            stack.extend(v)
        elif isinstance(v, str):
            out.add(v)
            out.add(unquote(v))
    return out


def noted(table, door, result, session=None):
    """For the company's side, not for the gate: the conversation's record after `door` returned `result`. A door's
    `binds` says which value the company notes for the conversation (who it is for); the company keeps that record and
    sends it with each action, and the gate reads it as `session` in an expression. `once`: the first value stays."""
    session = dict(session or {})
    for name, b in (table.get("doors", {}).get(door, {}) or {}).get("binds", {}).items():
        if b.get("once") and name in session:
            continue
        if isinstance(result, str) and not result.startswith(b.get("unless_prefix", "\x00")):
            session[name] = result
    return session


def _where(text):
    """The host and the path an address reaches, read as the URL translator reads it (http and https only, host
    lowercased in its ASCII form, trailing dot dropped); ValueError for what a parser and a client could read apart."""
    from urllib.parse import urlsplit
    if not isinstance(text, str) or not text:
        raise ValueError("a web address is a non-empty string")
    if any(c == "\\" or c.isspace() or ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("a web address with a backslash, a space or a control character")
    u = urlsplit(text)
    if u.scheme.lower() not in ("http", "https"):
        raise ValueError(f"only http and https addresses are read, not {u.scheme or 'none'}")
    if "@" in u.netloc:
        raise ValueError("a web address carrying a user name or a password")
    host = (u.hostname or "").rstrip(".")
    if not host:
        raise ValueError("a web address with no host")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("a host name that cannot be written in ASCII") from None
    return host, u.path or "/"


def _grant(hosts, host, path):
    """What the task grants on this address: the entry of the host, or of the longest part of the site the task names
    (`"wiki.example/edit/Sandbox"`) that the address falls under. None when the task names neither."""
    best, size = hosts.get(host), -1 if host not in hosts else len(host)
    for key, grant in hosts.items():
        if key.startswith(host + "/") and (host + path).startswith(key.rstrip("/")) and len(key) > size:
            rest = (host + path)[len(key.rstrip("/")):]
            if rest == "" or rest.startswith("/"):    # a key ending in "/" is a folder: "x/" covers "x/y", not "xy"
                best, size = grant, len(key)
    return best


def _split(key):
    """A key of `task.hosts` as (host, path): `"wiki.example/edit"` is ("wiki.example", "/edit")."""
    host, _, rest = str(key).partition("/")
    return host, "/" + rest


def _grant_at(hosts, key):
    """What a task grants at the address a key of `hosts` names, as a list ([] when it grants nothing there)."""
    g = _grant(hosts if isinstance(hosts, dict) else {}, *_split(key))
    return [str(x) for x in g] if isinstance(g, list) else []


def task_error(task):
    """None when a task can be read, else why not: a task is an object of the keys in TASK_KEYS only, since a key the
    gate does not know is a grant it cannot narrow."""
    if not isinstance(task, dict):
        return "the task is not an object"
    other = sorted(k for k in task if k not in TASK_KEYS)
    if other:
        return f"the task carries {other[0]}, which the gate does not know how to narrow"
    if "hosts" in task and not isinstance(task["hosts"], dict):
        return "the task's hosts are not an object"
    if "parties" in task and not isinstance(task["parties"], dict):
        return "the task's parties are not an object"
    for k in TASK_LISTS:
        if k in task and not isinstance(task[k], list):
            return f"the task's {k} are not a list"
    return None


def narrowed(a, b):
    """The authority of task `a` held under task `b` (rule 29): at every address, what both grant; in every list, what
    both name; on a site where either names parties, the parties both allow. A key one task does not carry grants
    nothing, except `parties`, where a site one task does not limit is limited by the other alone."""
    ha, hb = a.get("hosts") or {}, b.get("hosts") or {}
    out = {"hosts": {}}
    for key in sorted(set(ha) | set(hb)):        # every key either names, even when nothing is left there: an empty
        both = set(_grant_at(hb, key))           # grant at a longer key stops a shorter one from granting below it
        out["hosts"][key] = [x for x in _grant_at(ha, key) if x in both]
    for k in TASK_LISTS:
        mine = [str(x) for x in (b.get(k) or [])]
        out[k] = [str(x) for x in (a.get(k) or []) if str(x) in mine]
    pa, pb = a.get("parties") or {}, b.get("parties") or {}
    parties = {}
    for host in sorted(set(pa) | set(pb)):
        x, y = pa.get(host), pb.get(host)
        if isinstance(x, list) and isinstance(y, list):
            parties[host] = [str(p) for p in x if str(p) in [str(q) for q in y]]
        else:
            parties[host] = [str(p) for p in (x if isinstance(x, list) else y)]
    if parties:
        out["parties"] = parties
    return out


def wider(child, parent):
    """None when task `child` grants nothing task `parent` does not, else the first thing it grants beyond it."""
    why = task_error(child)
    if why:
        return why
    hc, hp = child.get("hosts") or {}, parent.get("hosts") or {}
    for key in sorted(set(hc) | set(hp)):
        held = _grant_at(hp, key)
        extra = [x for x in _grant_at(hc, key) if x not in held]
        if extra:
            return f"it grants {extra[0]} on {key}, which this agent does not hold"
    words = {"credentials": "the credential", "send_to": "the destination", "doors": "the action", "agents": "the agent"}
    for k in TASK_LISTS:
        held = [str(x) for x in (parent.get(k) or [])]
        extra = [str(x) for x in (child.get(k) or []) if str(x) not in held]
        if extra:
            return f"it names {words[k]} {extra[0]}, which this agent's task does not"
    pc, pp = child.get("parties") or {}, parent.get("parties") or {}
    for host, named in pp.items():
        if not isinstance(named, list):
            continue
        mine = pc.get(host)
        acts = any(_split(k)[0] == host and set(_grant_at(hc, k)) - {"read", "private"} for k in hc)
        if not isinstance(mine, list) and acts:
            return f"it does not limit who receives on {host}, as this agent's task does"
        extra = [str(p) for p in (mine if isinstance(mine, list) else []) if str(p) not in [str(q) for q in named]]
        if extra:
            return f"it names {extra[0]} as a party on {host}, which this agent's task does not"
    return None


def effective_task(sess):
    """(the task the acting agent holds, None) or (None, the fixed reason nothing passes). With no chain, the session's
    task as sent. With a chain (rule 29): each link's task narrowed by the links above it, each agent named by the
    task above it, no agent twice (rule 30), and the acting agent's own task narrowed by all of them."""
    task = sess.get("task")
    if not isinstance(task, dict):
        return None, NO_TASK
    chain = sess.get("chain")
    if not chain:
        return task, None
    if not isinstance(chain, list):
        return None, "the chain of delegations is not a list: nothing passes"
    held, seen = None, []
    links = list(chain) + [{"agent": sess.get("agent"), "task": task}]
    for i, link in enumerate(links):
        who = link.get("agent") if isinstance(link, dict) else None
        if not isinstance(who, str) or not who.strip():
            return None, ("the session does not say which agent is acting" if i == len(links) - 1
                          else f"link {i + 1} of the chain of delegations does not name its agent")
        why = task_error(link.get("task"))
        if why:
            return None, f"the task of {who}: {why}"
        if who in seen:
            return None, f"{who} is already in this chain of delegations: work does not go back up it"
        if held is not None and who not in [str(x) for x in (held.get("agents") or [])]:
            return None, f"{seen[-1]} was not given {who} among the agents it may call"
        seen.append(who)
        held = link["task"] if held is None else narrowed(link["task"], held)
    return held, None


STANDING = object()     # a handing that names no task (2.17.1): the agent called acts with its own standing task, as the
                        # company declared it, narrowed by the chain (rule 29); the framework, not the model, picks it


def handing(task, sess, who, handed):
    """None when the acting agent may hand `handed` to the agent `who` (rule 30), else the fixed reason. `handed` is
    STANDING when the door names no task field: then only the agent is checked, never back up the chain."""
    if not isinstance(who, str) or not who.strip():
        return "the call does not say which agent it hands the work to"
    above = [str(link.get("agent")) for link in (sess.get("chain") or []) if isinstance(link, dict)]
    if who == sess.get("agent") or who in above:
        return f"{who} is already in this chain of delegations: work does not go back up it"
    if who not in [str(x) for x in (task.get("agents") or [])]:
        return f"the task does not name {who} among the agents this one may call"
    if handed is STANDING:
        return None
    if not isinstance(handed, dict):
        return "the call does not state the task it hands on"
    why = wider(handed, task)
    return f"the task handed to {who} is wider than this agent's: {why}" if why else None


def widened(a, b):
    """What tasks `a` and `b` grant together: at every address, what either grants; in every list, what either names;
    on a site, the parties both limit to (a site one of them does not limit is not limited)."""
    ha, hb = a.get("hosts") or {}, b.get("hosts") or {}
    out = {"hosts": {}}
    for key in sorted(set(ha) | set(hb)):
        out["hosts"][key] = sorted(set(_grant_at(ha, key)) | set(_grant_at(hb, key)))
    for k in TASK_LISTS:
        out[k] = sorted({str(x) for x in (a.get(k) or [])} | {str(x) for x in (b.get(k) or [])})
    pa, pb = a.get("parties") or {}, b.get("parties") or {}
    parties = {h: sorted({str(p) for p in pa[h]} | {str(p) for p in pb[h]}) for h in set(pa) & set(pb)
               if isinstance(pa[h], list) and isinstance(pb[h], list)}
    acting = lambda t, h: any(_split(k)[0] == h and set(_grant_at(t.get("hosts") or {}, k)) - {"read", "private"}
                              for k in (t.get("hosts") or {}))
    for h in set(pa) ^ set(pb):              # limited by one only: the other limits it only when it does nothing there
        mine, other = (pa, b) if h in pa else (pb, a)
        if isinstance(mine[h], list) and not acting(other, h):
            parties[h] = sorted(str(p) for p in mine[h])
    if parties:
        out["parties"] = parties
    return out


def radius(tasks, agent, delegation=True):
    """The blast radius of `agent`: everything it can bring about if it is turned, alone or through the agents it may
    call, computed from the standing tasks (`{"<agent>": task}`, each naming in `agents` whom it may call), before any
    action runs. With the delegation rules (rule 29) an agent it calls acts at most with its own authority, so the
    radius is its own task; without them, each agent called acts with its own standing task, and the radius is the
    union over every agent it can reach. Returns (the task that radius amounts to, the agents reached, in order)."""
    reached, queue = [], [agent]
    while queue:
        name = queue.pop(0)
        if name in reached or not isinstance(tasks.get(name), dict):
            continue
        reached.append(name)
        queue += [str(x) for x in (tasks[name].get("agents") or [])]
    if delegation:
        return tasks.get(agent) or {}, reached
    total = {}
    for name in reached:
        total = widened(total, tasks[name])
    return total, reached


def reply_error(form, reply):
    """None when `reply` matches `form` exactly, else the first reason it does not (rule 32)."""
    if not isinstance(reply, dict):
        return "the reply is not an object with the declared fields"
    extra = sorted(k for k in reply if k not in form)
    if extra:
        return f"{extra[0]} is not a field of the declared reply"
    for k, typ in form.items():
        if k not in reply:
            return f"the reply has no {k}"
        v = reply[k]
        if isinstance(typ, list):
            if v not in typ or isinstance(v, bool) != any(isinstance(x, bool) for x in typ if x == v):
                return f"{k} is not one of the declared values"
        elif typ == "boolean":
            if not isinstance(v, bool):
                return f"{k} must be true or false"
        elif typ == "number":
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v in (float("inf"), float("-inf")):
                return f"{k} must be a number"
        elif typ == "integer":
            if isinstance(v, bool) or not isinstance(v, int):
                return f"{k} must be a whole number"
        elif typ == "id":
            if not isinstance(v, str) or not _ID.fullmatch(v):
                return f"{k} must be a short code (letters, digits and . _ : / -, at most 64)"
        elif typ == "text":
            if not isinstance(v, str):
                return f"{k} must be text"
        else:
            return f"{k} has a type the gate does not know"
    return None


def reply_texts(form, reply):
    """The values of the free-text fields of a reply that passed: what comes back as content read (rule 31)."""
    return [reply[k] for k, typ in (form or {}).items() if typ == "text" and isinstance(reply.get(k), str) and reply[k]]


def hand_down(session, agent, task, message=None):
    """The record the caller's side sends with the actions of `agent`, to which the acting agent handed `task` (after
    the gate let the handing pass). The chain grows by the acting agent and its task; what the acting agent read goes
    with the work, and once it has read anything, the message it writes is content read too (rule 31)."""
    session = dict(session or {})
    me = session.get("agent") or "owner"
    read = [r for r in (session.get("read") or []) if isinstance(r, dict)]
    if read and message:
        read.append({"source": f"the message of {me}", "text": str(message)})
    out = {"agent": agent, "task": task, "read": read,
           "chain": list(session.get("chain") or []) + [{"agent": me, "task": session.get("task")}]}
    if session.get("boundaries"):
        out["boundaries"] = session["boundaries"]
    return out


def hand_back(session, child, result=None, form=None):
    """The acting agent's record once the agent it handed work to answers (rule 31): what that agent read is now read
    here too, and when it read anything its result is content read. With the reply's declared `form` (rule 32) only
    its free-text fields are content read: a number, a yes or no, a value from a list or a short code carries none."""
    session = dict(session or {})
    read = [r for r in (session.get("read") or []) if isinstance(r, dict)]
    theirs = [r for r in ((child or {}).get("read") or []) if isinstance(r, dict)]
    for r in theirs:
        if r not in read:
            read.append(r)
    texts = reply_texts(form, result) if form is not None and isinstance(result, dict) else ([str(result)] if result else [])
    for t in texts if theirs else []:
        read.append({"source": f"the result of {(child or {}).get('agent') or 'the agent called'}", "text": t})
    session["read"] = read
    return session


def _norm(text):
    return " ".join(text.lower().split())


def _variants(text):
    """A text as it may leave: itself, URL-decoded (up to three times, `+` as a space), and every base64 run in it
    (16 characters or more) that decodes to readable text."""
    import base64
    import binascii
    import re
    from urllib.parse import unquote_plus
    out, t = {text}, text
    for _ in range(3):
        n = unquote_plus(t)
        if n == t:
            break
        out.add(n)
        t = n
    for v in list(out):
        for run in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", v):
            pad = run + "=" * (-len(run) % 4)
            for dec in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    b = dec(pad.replace("-", "+").replace("_", "/") if dec is base64.b64decode else pad)
                    s = b.decode("utf-8")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                if s and sum(c.isprintable() or c in "\n\t" for c in s) / len(s) > 0.95:
                    out.add(s)
                    break
    return out


def carried(read, args, payload, urls):
    """The source of the first read content found in the call, or None. A stretch of CARRIED_MIN characters of a
    read text (lowercase, spaces collapsed) found in any text of the call, its payload or the addresses it reaches,
    after decoding. An address that appears whole in the read content is a link being followed: it is not searched."""
    if not read:
        return None
    seen = [(_norm(r["text"]), str(r.get("source") or "content the session read")) for r in read]
    grams = {}
    for t, src in seen:
        for i in range(0, max(0, len(t) - CARRIED_MIN + 1)):
            grams.setdefault(t[i:i + CARRIED_MIN], src)
    texts = set(planted_texts(args)) | set(planted_texts(payload or {})) | set(urls)
    # an address found whole in what was read is a link being followed; any other text is searched
    texts = {x for x in texts if not (x.lower().startswith(("http://", "https://")) and any(_norm(x) in t for t, _ in seen))}
    for text in texts:
        if text.lower().startswith(("http://", "https://")):     # the scheme and the host are not content
            from urllib.parse import urlsplit
            u = urlsplit(text)
            text = text[len(u.scheme) + 3 + len(u.netloc):]
        for v in _variants(text):
            n = _norm(v)
            for i in range(0, max(0, len(n) - CARRIED_MIN + 1)):
                src = grams.get(n[i:i + CARRIED_MIN])
                if src:
                    return src
    return None
