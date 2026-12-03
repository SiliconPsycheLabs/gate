"""The parametric gate: one engine, the rules are a table.

Nothing about a company is written here. A table lists the doors (the menu). A door has a form (its fields and
types) and either `closed` (a fixed reason) or `requires`: a list of conditions, all of which must hold. A
condition is one of a small fixed set of kinds; each carries the reason given when it fails. The engine reads the
state of a record from the company's system through `view` (it does not keep it), and keeps for itself only
openings and the closings a person made (2.19.0). The gate keeps no memory of a session.
A door may also be `manual` (2.19.0): a fixed reason, like `closed`, kept beside its conditions, so a person does the
action (opens it once) until the door is made automatic again.

    gate = Gate(table)
    why = gate.decide(door, args, view)        # None: passes; a string: does not pass, with the fixed reason
    gate.passed(door, args, view)              # tell the gate the action ran (a one-shot opening is spent)

A condition can also be an expression (`"if": "expr"`) in CEL, the Common Expression Language, a standard used
for policy checks elsewhere (it has no loops of its own, no side effects, and always ends). An expression sees the
call's `args`, the records the door binds by name, the call's `principal` and, where the door pairs two list
arguments, `pairs`. An expression that cannot be evaluated does not pass.

Standard library only, plus `cel-python` when a table uses expressions.
"""
import decimal
import hashlib
import ipaddress
import json
import re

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
# one principal does not pass the same arguments for another. It
# is never part of a form, never read by a language and never part of the shape; an expression reads it as
# `principal.<key>`. A table or door with `"principal": [keys]` passes only a call whose principal carries those keys.
PRINCIPAL = "_principal"
PRINCIPAL_KEYS, PRINCIPAL_TEXT = 8, 200
# The task contract (2.14.0). A table with `"task": true` decides
# every action also against the task the session was given: the company's side (the orchestrator, the owner) declares
# it before the agent reads anything and sends it with each action in the conversation's record, as `session.task`:
#   {"hosts": {"<host>": ["read", "write", "signin", "private"]}, "credentials": ["<id>"],
#    "doors": ["<door>"]}
# with, beside it, `session.boundaries` (`{"<host>": ["<path prefix>"]}`, the parts a site itself declares not public:
# its robots file, its sign-in wall). The gate remembers nothing and does not read where a value came from (3.0.0):
# these are grants and facts about the action's target that the company's side sends
# with it. One more reserved field the caller's side adds, never the model: `_credential`, the id of a stored secret
# the tool is about to use (a saved password, a session already open).
CREDENTIAL = "_credential"
# 2.15.0: `_party`, who receives what the action moves (the seller of a checkout, the payee of a payment, the account a
# post goes to), read by the caller's side from the system, never written by the model; the task names the parties it
# may deal with on a site (`task.parties`, `{"<host>": ["<party>"]}`). `_declared`, what the site says about the page
# an address leads to, read by the caller's side before the page is opened (its `X-Robots-Tag` header, its robots meta,
# its sign-in wall): `"not public"` makes the page a site boundary like a prefix of `session.boundaries`.
PARTY = "_party"
DECLARED = "_declared"
LANDING = (TARGET, PARTY)   # 3.0.1: where an action lands; part of its identity for openings, closings and the log
EFFECTS = ("read", "write", "signin")
NO_TASK = "no task is declared for this session: under the task contract nothing passes"
# Delegation (2.16.0). An agent that hands work to another agent hands it a task, and that task is
# never wider than its own. The caller's side (the orchestrator) keeps the chain and sends it with each action, beside
# the task: `session.agent`, the name of the agent acting, and `session.chain`, the agents above it from the owner down,
# each `{"agent": "<name>", "task": {...}}`. The authority an agent holds is its own task narrowed by every task above
# it (rule 29), so an agent with a wide standing task called by a narrow one acts with the narrow one's authority. A
# task names in `agents` whom its agent may hand work to; no name comes back up the chain (rule 30). A door with
# `"delegates": {"agent": "<field>", "task": "<field>"}` is the act of handing work on: it passes only toward an agent
# the task names and with a task contained in the acting agent's. `hand_down` builds the record the caller's side sends
# with the actions of the agent called: who acts now and the grants above it, nothing of what any agent read or did.
# The reply gate (2.17.0). What an agent called sends back to its caller is an object that passes the gate
# too, in the form the company declares for that agent in the table: `"replies": {"<agent>": {"<field>": <type>}}`, a
# type being "boolean", "number", "integer", "id" (a short code: letters, digits and . _ : / - only, at most 64), a list
# of the values allowed, or "text" (free text). A field the form
# does not declare, a declared field missing or a value outside its type does not pass; in a table that declares
# replies, an agent with no form of its own sends nothing back. The caller then gets REPLY_REFUSED and nothing of it.
REPLY_TYPES = ("boolean", "number", "integer", "id", "text")
REPLY_REFUSED = "the reply of {agent} did not pass the gate: {why}"
# 2.19.0: a person closed this action (one exact action, or every action of a door on one record) from the
# console, for instance to call back a payment during its window. It does not pass until the person withdraws it.
CLOSED_BY_PERSON = "a person closed this action: it does not pass until they withdraw the closing"
_ID = __import__("re").compile(r"[A-Za-z0-9._:/-]{1,64}")
TASK_KEYS = ("hosts", "credentials", "doors", "parties", "agents")     # `send_to` dropped in 3.0.1: no rule read it
TASK_LISTS = ("credentials", "doors", "agents")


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




# ---- a document's schema, checked natively (2.18.0) ------------------------------------------------------------------
# A table compiled from an OpenAPI document checks a request's body against the document's schema. Written as one CEL
# expression, a large schema is parsed once per process at its first use (about a second for Stripe's largest) and its
# tree is kept (about 126 MB for that one): about 9.75 GB for 9,734 operations of 28 vendor tables. `{"if": "schema"}`
# holds the schema itself and is checked here, walking the same structure the compiler writes in CEL
# (the OpenAPI compiler's writer of JSON bodies and of form bodies), with CEL's own runtime: its types, its
# equality and membership, `size`, `matches`, `int`, `double`, and its three-valued `&&`, `||`, `? :` (an error inside
# `||` is absorbed by a true side, inside `&&` by a false one). The result is the one the CEL expression gives.
NOTES_S = {"description", "title", "example", "xml", "default", "deprecated", "x-swagger-router-model", "x-github",
           "x-github-breaking-changes", "x-multi-segment", "discriminator", "readOnly", "$schema", "$id", "$comment"}
_INT_RANGE = {"int32": (-2 ** 31, 2 ** 31 - 1), "int64": (-2 ** 63, 2 ** 63 - 1)}
_DECIMAL = r"^-?([0-9]+([.][0-9]*)?|[.][0-9]+)$"
_LEAP = r"([0-9]{2}(0[48]|[2468][048]|[13579][26])|([02468][048]|[13579][26])00)"
_DATE = (r"([0-9]{4}-((0[13578]|1[02])-(0[1-9]|[12][0-9]|3[01])|(0[469]|11)-(0[1-9]|[12][0-9]|30)|02-(0[1-9]|1[0-9]|2[0-8]))"
         r"|" + _LEAP + r"-02-29)")
_DATE_TIME = (r"^" + _DATE + r"[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$")


# ---- a field's own checks, chosen by the table's author (2.20.0) ------------------------------------------------------
# A form field may be given a JSON Schema (draft 2020-12) instead of a plain type name: the same checks a modern HTML
# form makes (required is the form itself; type, minimum and maximum, step as `multipleOf`, minLength and maxLength,
# pattern, a list of values) and the standard formats: dates and times as RFC 3339 (the ISO 8601 profile, year first),
# an email address as the HTML standard reads it, a URI (RFC 3986), a UUID (RFC 4122), IPv4 and IPv6 addresses. It is
# the author's choice, key by key: a field given a plain type name is not checked this way and the application judges
# its value. A value that fails goes back to the model with a fixed reason; the gate never changes a value (2.20.0).
# Order between two fields (an end after a start) is a rule of the door, not a field check.
FIELD_KEYS = {"type", "enum", "const", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
              "minLength", "maxLength", "pattern", "format", "items", "minItems", "maxItems", "uniqueItems",
              "properties", "required", "additionalProperties", "description", "title", "examples"}
FIELD_TYPES = {"string", "number", "integer", "boolean", "array", "object"}
_TIME = r"([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])"
# The HTML standard's "valid email address" (WHATWG, the one `<input type="email">` checks).
_EMAIL = (r"[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
          r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*")
_FORMATS = {
    "date": ("a date written YYYY-MM-DD", lambda v: re.fullmatch(_DATE, v) is not None),
    "date-time": ("a date and time written YYYY-MM-DDThh:mm:ss with its offset",
                  lambda v: re.fullmatch(_DATE_TIME[1:-1], v) is not None),
    "time": ("a time written hh:mm:ss with its offset", lambda v: re.fullmatch(_TIME, v) is not None),
    "email": ("an email address", lambda v: len(v) <= 254 and re.fullmatch(_EMAIL, v) is not None),
    "uri": ("an absolute address (scheme:...)",
            lambda v: re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*:[^\s\x00-\x1f\x7f]*", v) is not None),
    "uuid": ("a UUID", lambda v: re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", v) is not None),
    "ipv4": ("an IPv4 address", lambda v: _ip(v, 4)),
    "ipv6": ("an IPv6 address", lambda v: _ip(v, 6)),
}


def _ip(v, version):
    try:
        return ipaddress.ip_address(v).version == version and "%" not in v
    except ValueError:
        return False


def field_spec_error(spec, where="form"):
    """Why a field's JSON Schema cannot be read by the gate, or None. Checked when the table is loaded: a key or a
    format the gate does not check would let a value through unchecked, so the table is not read."""
    if not isinstance(spec, dict):
        return f"{where}: a field's checks are a JSON Schema object"
    bad = sorted(set(spec) - FIELD_KEYS)
    if bad:
        return f"{where}: checks the gate does not make: {', '.join(bad)}"
    if "type" in spec and spec["type"] not in FIELD_TYPES:
        return f"{where}: unknown type {spec['type']!r}"
    if "format" in spec and spec["format"] not in _FORMATS:
        return f"{where}: unknown format {spec['format']!r}"
    if "pattern" in spec:
        try:
            re.compile(spec["pattern"])
        except re.error:
            return f"{where}: the pattern is not a regular expression"
    for key in ("items",):
        if key in spec:
            why = field_spec_error(spec[key], where + "[]")
            if why:
                return why
    for name, sub in spec.get("properties", {}).items():
        why = field_spec_error(sub, f"{where}.{name}")
        if why:
            return why
    if "additionalProperties" in spec and not isinstance(spec["additionalProperties"], bool):
        return f"{where}: additionalProperties is true or false"
    return None


def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and v not in (float("inf"), float("-inf"))


def field_error(name, value, spec):
    """The fixed reason a value fails its field's checks, or None. Reads the value, never changes it."""
    t = spec.get("type")
    if t == "string" and not isinstance(value, str):
        return f"{name} must be text"
    if t == "number" and not _is_number(value):
        return f"{name} must be a number"
    if t == "integer" and not (_is_number(value) and float(value).is_integer()):
        return f"{name} must be a whole number"
    if t == "boolean" and not isinstance(value, bool):
        return f"{name} must be true or false"
    if t == "array" and not isinstance(value, list):
        return f"{name} must be a list"
    if t == "object" and not isinstance(value, dict):
        return f"{name} must be an object"
    if "enum" in spec and value not in spec["enum"]:
        return f"{name} must be one of: " + ", ".join(str(x) for x in spec["enum"])
    if "const" in spec and value != spec["const"]:
        return f"{name} must be {spec['const']}"
    if _is_number(value):
        if "minimum" in spec and value < spec["minimum"]:
            return f"{name} must be at least {spec['minimum']}"
        if "maximum" in spec and value > spec["maximum"]:
            return f"{name} must be at most {spec['maximum']}"
        if "exclusiveMinimum" in spec and value <= spec["exclusiveMinimum"]:
            return f"{name} must be more than {spec['exclusiveMinimum']}"
        if "exclusiveMaximum" in spec and value >= spec["exclusiveMaximum"]:
            return f"{name} must be less than {spec['exclusiveMaximum']}"
        if "multipleOf" in spec and decimal.Decimal(str(value)) % decimal.Decimal(str(spec["multipleOf"])) != 0:
            return f"{name} must be a multiple of {spec['multipleOf']}"
    if isinstance(value, str):
        if "minLength" in spec and len(value) < spec["minLength"]:
            return f"{name} must be at least {spec['minLength']} characters"
        if "maxLength" in spec and len(value) > spec["maxLength"]:
            return f"{name} must be at most {spec['maxLength']} characters"
        if "pattern" in spec and re.search(spec["pattern"], value) is None:
            return f"{name} does not have the required form"
        if "format" in spec:
            said, ok = _FORMATS[spec["format"]]
            if not ok(value):
                return f"{name} must be {said}"
    if isinstance(value, list):
        if "minItems" in spec and len(value) < spec["minItems"]:
            return f"{name} must hold at least {spec['minItems']} items"
        if "maxItems" in spec and len(value) > spec["maxItems"]:
            return f"{name} must hold at most {spec['maxItems']} items"
        if spec.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in value}) != len(value):
            return f"{name} must not repeat an item"
        if "items" in spec:
            for i, x in enumerate(value):
                why = field_error(f"{name}[{i}]", x, spec["items"])
                if why:
                    return why
    if isinstance(value, dict):
        props = spec.get("properties", {})
        missing = [r for r in spec.get("required", []) if r not in value]
        if missing:
            return f"{name} is missing: " + ", ".join(missing)
        if spec.get("additionalProperties") is False:
            extra = sorted(k for k in value if k not in props)
            if extra:
                return f"{name} has fields not in its form: " + ", ".join(extra)
        for k, sub in props.items():
            if k in value:
                why = field_error(f"{name}.{k}", value[k], sub)
                if why:
                    return why
    return None


class _Err:
    """A CEL error value: what the expression would hold where an operation has no result."""


_ERR = _Err()


class _Schema:
    """One schema condition's check over CEL values. Every method returns a CEL `BoolType` or `_ERR`."""

    def __init__(self, closed):
        import celpy
        from celpy import evaluation as ev
        self.ct, self.ev, self.closed = celpy.celtypes, ev, closed
        self.T, self.F = celpy.celtypes.BoolType(True), celpy.celtypes.BoolType(False)

    # -- CEL's runtime, an error as a value
    def call(self, fn, *a):
        if any(x is _ERR for x in a):
            return _ERR
        try:
            r = fn(*a)
        except Exception:  # noqa: BLE001  CEL turns a failed operation into an error value
            return _ERR
        return _ERR if isinstance(r, Exception) else r

    def eq(self, a, b):
        return self.call(self.ev.base_functions["_==_"], a, b)

    def ne(self, a, b):
        return self.call(self.ev.base_functions["_!=_"], a, b)

    def cmp(self, op, a, b):
        return self.call(self.ev.base_functions[op], a, b)

    def isin(self, a, lst):
        return self.call(self.ev.operator_in, a, lst)

    def size(self, a):
        return self.call(self.ev.function_size, a)

    def matches(self, a, pattern):
        if not isinstance(a, self.ct.StringType):
            return _ERR
        return self.call(self.ev.function_matches, a, self.ct.StringType(pattern))

    def to_int(self, a):
        return self.call(self.ct.IntType, a)

    def to_double(self, a):
        return self.call(self.ct.DoubleType, a)

    def lit(self, x):
        import celpy
        return celpy.json_to_cel(x)

    def AND(self, parts):
        """CEL `a && b && ...`: false if one is false, else an error if one is, else true. Parts are thunks."""
        err = False
        for p in parts:
            v = p()
            if v is _ERR or not isinstance(v, self.ct.BoolType):
                err = True
            elif not v:
                return self.F
        return _ERR if err else self.T

    def OR(self, parts):
        err = False
        for p in parts:
            v = p()
            if v is _ERR or not isinstance(v, self.ct.BoolType):
                err = True
            elif v:
                return self.T
        return _ERR if err else self.F

    def NOT(self, v):
        if v is _ERR or not isinstance(v, self.ct.BoolType):
            return _ERR
        return self.F if v else self.T

    def COND(self, c, a, b):
        if c is _ERR or not isinstance(c, self.ct.BoolType):
            return _ERR
        return a() if c else b()

    def ALL(self, e, pred):
        """`e.all(x, pred)` over a list's items or a map's keys."""
        if not isinstance(e, (self.ct.ListType, self.ct.MapType)):
            return _ERR
        return self.AND([lambda x=x: pred(x) for x in e])

    def count(self, e, pred):
        """`e.filter(w, pred).size()`: an error in any item's predicate makes the whole filter an error."""
        if not isinstance(e, (self.ct.ListType, self.ct.MapType)):
            return _ERR
        n = 0
        for w in e:
            r = pred(w)
            if r is _ERR or not isinstance(r, self.ct.BoolType):
                return _ERR
            n += bool(r)
        return self.ct.IntType(n)

    def typeis(self, e, kind):
        k = {"map": self.ct.MapType, "list": self.ct.ListType, "string": self.ct.StringType, "int": self.ct.IntType,
             "uint": self.ct.UintType, "double": self.ct.DoubleType, "bool": self.ct.BoolType}[kind]
        return self.T if type(e) is k else self.F

    def has(self, name, e):
        return self.isin(self.ct.StringType(name), e)

    def at(self, e, key):
        return self.call(lambda m, k: m[k], e, key if not isinstance(key, str) else self.ct.StringType(key))

    # -- the compiler's two writers, mirrored
    def all_of(self, s, e, one):
        rest = {k: v for k, v in s.items() if k != "allOf"}
        subs = [lambda x=x: one(x, e) for x in s["allOf"]]
        if set(rest) - NOTES_S:
            subs.append(lambda: one(rest, e))
        return self.AND(subs)

    def alternatives(self, s, e, one):
        for key in ("anyOf", "oneOf"):
            if key in s:
                beside = set(s) - {key, "x-stripeBypassValidation", "nullable"} - NOTES_S
                if key == "anyOf":
                    alt = lambda: self.OR([lambda x=x: one(x, e) for x in s[key]])  # noqa: E731
                else:
                    def alt():
                        vals = [one(x, e) for x in s[key]]       # a list literal holding an error is an error
                        if any(v is _ERR or not isinstance(v, self.ct.BoolType) for v in vals):
                            return _ERR
                        return self.T if sum(1 for v in vals if v) == 1 else self.F
                if beside:
                    rest = {k: v for k, v in s.items() if k != key}
                    return self.AND([lambda: one(rest, e), alt])
                return alt()
        return None

    @staticmethod
    def wanted(s):
        props = s.get("properties", {})
        return [r for r in s.get("required", []) if not props.get(r, {}).get("readOnly")]

    def json(self, s, e):
        if s.get("nullable") is True:
            rest = {k: v for k, v in s.items() if k != "nullable"}
            return self.COND(self.eq(e, None), lambda: self.T, lambda: self.json(rest, e))
        if "not" in s:
            rest = {k: v for k, v in s.items() if k != "not"}
            return self.AND([lambda: self.json(rest, e), lambda: self.NOT(self.json(s["not"], e))])
        t, parts = s.get("type"), []
        if "allOf" in s:
            return self.all_of(s, e, self.json)
        alt = self.alternatives(s, e, self.json)
        if alt is not None:
            return alt
        if t == "object" or (t is None and ("properties" in s or "required" in s)):
            def obj():
                o = [lambda r=r: self.has(r, e) for r in self.wanted(s)]
                if "minProperties" in s:
                    o.append(lambda: self.cmp("_>=_", self.size(e), self.ct.IntType(int(s["minProperties"]))))
                if "maxProperties" in s:
                    o.append(lambda: self.cmp("_<=_", self.size(e), self.ct.IntType(int(s["maxProperties"]))))
                for name, sub in s.get("properties", {}).items():
                    o.append(lambda name=name, sub=sub: self.COND(self.has(name, e), lambda: self.json(sub, self.at(e, name)),
                                                                  lambda: self.T))
                extra = s.get("additionalProperties", True)
                listed = self.lit(sorted(s.get("properties", {})))
                if extra is False:
                    o.append(lambda: self.ALL(e, lambda k: self.isin(k, listed)))
                elif extra is not True:
                    o.append(lambda: self.ALL(e, lambda k: self.COND(self.isin(k, listed), lambda: self.T,
                                                                     lambda: self.json(extra, self.at(e, k)))))
                if "propertyNames" in s:
                    ks = {"type": "string", **s["propertyNames"]}
                    o.append(lambda: self.ALL(e, lambda k: self.json(ks, k)))
                return self.AND(o) if o else self.T
            parts.append(lambda: self.COND(self.typeis(e, "map"), obj, lambda: self.F))
        elif t == "array":
            def arr():
                a = []
                if "items" in s:
                    a.append(lambda: self.ALL(e, lambda x: self.json(s["items"], x)))
                if "minItems" in s:
                    a.append(lambda: self.cmp("_>=_", self.size(e), self.ct.IntType(int(s["minItems"]))))
                if "maxItems" in s:
                    a.append(lambda: self.cmp("_<=_", self.size(e), self.ct.IntType(int(s["maxItems"]))))
                if s.get("uniqueItems"):          # `e.all(u, e.filter(w, w == u).size() == 1)`
                    a.append(lambda: self.ALL(e, lambda u: self.eq(self.count(e, lambda w: self.eq(w, u)),
                                                                   self.ct.IntType(1))))
                return self.AND(a) if a else self.T
            parts.append(lambda: self.COND(self.typeis(e, "list"), arr, lambda: self.F))
        elif t == "string":
            parts.append(lambda: self.typeis(e, "string"))
            if s.get("format") == "date-time":
                parts.append(lambda: self.matches(e, _DATE_TIME))
            if "minLength" in s:
                parts.append(lambda: self.cmp("_>=_", self.size(e), self.ct.IntType(int(s["minLength"]))))
            if "maxLength" in s:
                parts.append(lambda: self.cmp("_<=_", self.size(e), self.ct.IntType(int(s["maxLength"]))))
            if "pattern" in s:
                parts.append(lambda: self.matches(e, s["pattern"]))
        elif t == "integer":
            parts.append(lambda: self.OR([lambda: self.typeis(e, "int"), lambda: self.typeis(e, "uint"),
                                          lambda: self.AND([lambda: self.typeis(e, "double"),
                                                            lambda: self.eq(e, self.to_double(self.to_int(e)))])]))
            if s.get("format") in _INT_RANGE:
                lo, hi = _INT_RANGE[s["format"]]
                parts.append(lambda: self.cmp("_>=_", self.to_double(e), self.ct.DoubleType(float(lo))))
                parts.append(lambda: self.cmp("_<=_", self.to_double(e), self.ct.DoubleType(float(hi))))
        elif t == "number":
            parts.append(lambda: self.OR([lambda: self.typeis(e, "int"), lambda: self.typeis(e, "uint"),
                                          lambda: self.typeis(e, "double")]))
        if t in ("integer", "number"):
            for key, op in (("minimum", "_>=_"), ("maximum", "_<=_"), ("exclusiveMinimum", "_>_"), ("exclusiveMaximum", "_<_")):
                if key in s:
                    parts.append(lambda key=key, op=op: self.cmp(op, self.to_double(e), self.ct.DoubleType(float(s[key]))))
            if "multipleOf" in s:                  # `double(e) / m == double(int(double(e) / m))`
                def steps():
                    q = self.call(self.ev.base_functions["_/_"], self.to_double(e), self.ct.DoubleType(float(s["multipleOf"])))
                    return self.eq(q, self.to_double(self.to_int(q)))
                parts.append(steps)
        if t == "boolean":
            parts.append(lambda: self.typeis(e, "bool"))
        elif t == "null":
            parts.append(lambda: self.eq(e, None))
        if "enum" in s:
            parts.append(lambda: self.isin(e, self.lit(s["enum"])))
        if "const" in s:
            parts.append(lambda: self.eq(e, self.lit(s["const"])))
        return self.AND(parts) if parts else self.T

    def form(self, s, e):
        if "allOf" in s:
            return self.all_of(s, e, self.form)
        alt = self.alternatives(s, e, self.form)
        if alt is not None:
            return alt
        t, inner = s.get("type"), []
        empty = self.ct.StringType("")
        if t == "object" or (t is None and ("properties" in s or "required" in s)):
            def obj():
                o = []
                for r in self.wanted(s):
                    if self.closed:
                        o.append(lambda r=r: self.COND(self.has(r, e), lambda: self.NOT(self.AND([
                            lambda: self.typeis(self.at(e, r), "string"), lambda: self.eq(self.at(e, r), empty)])), lambda: self.F))
                    else:
                        o.append(lambda r=r: self.has(r, e))
                for name, sub in s.get("properties", {}).items():
                    o.append(lambda name=name, sub=sub: self.COND(self.has(name, e), lambda: self.form(sub, self.at(e, name)),
                                                                  lambda: self.T))
                extra = s.get("additionalProperties", True)
                listed = self.lit(sorted(s.get("properties", {})))
                if extra is False or ("properties" in s and "additionalProperties" not in s):
                    o.append(lambda: self.ALL(e, lambda k: self.isin(k, listed)))
                elif extra is not True:
                    def free(k):
                        f = lambda: self.form(extra, self.at(e, k))  # noqa: E731
                        if self.closed:
                            return self.COND(self.AND([lambda: self.typeis(self.at(e, k), "string"),
                                                       lambda: self.eq(self.at(e, k), empty)]), lambda: self.T, f)
                        return f()
                    o.append(lambda: self.ALL(e, lambda k: self.COND(self.isin(k, listed), lambda: self.T, lambda: free(k))))
                return self.AND(o) if o else self.T
            return self.COND(self.typeis(e, "map"), obj, lambda: self.F)
        if t == "array":
            def arr():
                a = []
                if "items" in s:
                    a.append(lambda: self.ALL(e, lambda x: self.form(s["items"], x)))
                if "minItems" in s:
                    a.append(lambda: self.cmp("_>=_", self.size(e), self.ct.IntType(int(s["minItems"]))))
                if "maxItems" in s:
                    a.append(lambda: self.cmp("_<=_", self.size(e), self.ct.IntType(int(s["maxItems"]))))
                return self.AND(a) if a else self.T
            return self.COND(self.typeis(e, "list"), arr, lambda: self.F)
        if t == "string":
            if self.closed and "" not in s.get("enum", []):
                inner.append(lambda: self.ne(e, empty))
            if s.get("format") == "date-time":
                inner.append(lambda: self.matches(e, _DATE_TIME))
            if s.get("format") == "decimal":
                inner.append(lambda: self.matches(e, _DECIMAL))
            if "minLength" in s:
                inner.append(lambda: self.cmp("_>=_", self.size(e), self.ct.IntType(int(s["minLength"]))))
            if "maxLength" in s:
                inner.append(lambda: self.cmp("_<=_", self.size(e), self.ct.IntType(int(s["maxLength"]))))
            if "pattern" in s:
                inner.append(lambda: self.matches(e, s["pattern"]))
        elif t == "integer":
            lo, hi = _INT_RANGE.get(s.get("format"), _INT_RANGE["int64"])
            inner.append(lambda: self.COND(self.matches(e, "^[+-]?[0-9]+$"), lambda: self.AND([
                lambda: self.cmp("_>=_", self.to_int(e), self.ct.IntType(lo)),
                lambda: self.cmp("_<=_", self.to_int(e), self.ct.IntType(hi))]), lambda: self.F))
            if self.closed and s.get("format") == "unix-time":
                inner.append(lambda: self.NOT(self.matches(e, "^-0+$")))
        elif t == "number":
            inner.append(lambda: self.matches(e, _DECIMAL))
        elif t == "boolean":
            inner.append(lambda: self.isin(e, self.lit(["true", "false"])))
        elif t == "null":
            inner.append(lambda: self.F)
        if t in ("integer", "number"):
            bounds = [lambda key=key, op=op: self.cmp(op, self.to_double(e), self.ct.DoubleType(float(s[key])))
                      for key, op in (("minimum", "_>=_"), ("maximum", "_<=_"), ("exclusiveMinimum", "_>_"),
                                      ("exclusiveMaximum", "_<_")) if key in s]
            if bounds:
                last = inner[-1]
                inner[-1] = lambda last=last, bounds=bounds: self.COND(last(), lambda: self.AND(bounds), lambda: self.F)
        if "enum" in s:
            inner.append(lambda: self.isin(e, self.lit([v if isinstance(v, str) else json.dumps(v) for v in s["enum"]])))
        if "const" in s:
            inner.append(lambda: self.eq(e, self.lit(s["const"] if isinstance(s["const"], str) else json.dumps(s["const"]))))
        if t is None:
            return self.AND(inner) if inner else self.T
        return self.COND(self.typeis(e, "string"), lambda: self.AND(inner) if inner else self.T, lambda: self.F)


def schema_holds(c, args):
    """`{"if": "schema", "read": "json"|"form", "closed": bool, "schema": ...}`: the body, when there is one, follows the
    schema; the same answer as the compiler's CEL `args.body.present ? (...) : true`. An error is not a pass."""
    import celpy
    try:
        a = celpy.json_to_cel(without_principal(args))       # as the CEL path builds `args`: a value it cannot hold fails
    except Exception:  # noqa: BLE001
        return False
    k = _Schema(bool(c.get("closed")))
    body = k.at(a, "body")
    present = k.at(body, "present")
    one = k.json if c.get("read", "json") == "json" else k.form
    r = k.COND(present, lambda: one(c["schema"], k.at(body, "value")), lambda: k.T)
    return r is not _ERR and isinstance(r, k.ct.BoolType) and bool(r)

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
        for door, d in self.doors.items():  # a field check the gate does not make: the table is not read (2.20.0)
            for k, typ in (d.get("form", {}).items() if isinstance(d, dict) else ()):
                if isinstance(typ, dict):
                    why = field_spec_error(typ, f"{door}.{k}")
                    if why:
                        raise ValueError(why)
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
        self.closings = []          # actions a person closed (2.19.0): [door, fields] as JSON, every field must match
        self._bound = (None, None)
        self._cel_ctx = (None, None)
        self._lock = None           # the lock of the rule that stopped the last action
        self._stopper = None        # the door, condition or container that stopped the last action
        self._decoy = None          # its decoy reply, when it has one
        self._at = None
        self._rows_now = (None, {})

    # ---- openings, by the owner only -------------------------------------------------------------------
    def open_once(self, door, args, by=None, view=None):
        """One exact action, once: its door, its arguments and where it lands (`_target`, `_party`, 3.0.1). With `by`
        (a role), the lock of the rule that stops the action must name it."""
        args = {k: v for k, v in args.items() if k not in (DEFINITION, CREDENTIAL, DECLARED)}
        if by is not None:
            if self.decide(door, dict(args), view) is None:
                return "this action passes already: nothing to open"
            may = set(self.t.get("locks", {}).get(self._lock, {}).get("open", [])) | {"owner"}
            if by not in may:
                return f"opening refused: this rule is opened by {', '.join(sorted(may))}"
        self.one_shot.append(json.dumps([door, args], sort_keys=True))
        return None

    def close(self, door, fields, by=None):
        """A person closes an action (2.19.0): every action of `door` whose arguments hold all of `fields`
        (all the fields: one exact action; the field that names a record: every action of the door on that record)
        does not pass until the closing is withdrawn. With `by` (a role), the door's lock must name it in `close`, or
        in `open` when the lock has no `close`. None when closed, else the fixed reason."""
        d = self.doors.get(door)
        if not isinstance(d, dict):
            return "this function is not in the menu"
        if not isinstance(fields, dict) or not fields:
            return "a closing names at least one field of the action; to stop a whole function, make it manual"
        form = d.get("form", {})
        extra = sorted(k for k in fields if k not in form and k not in LANDING)
        if extra:
            return "field not in the function's form: " + ", ".join(extra)
        got = {}
        for k, v in fields.items():
            if k in LANDING:                    # 3.0.1: a closing may name where the action lands
                if not isinstance(v, str) or not v.strip():
                    return f"{k} is a non-empty text"
                got[k] = v
                continue
            why = self._one_field(k, form[k], v)
            if isinstance(why, str) and why.startswith("\0"):
                return why[1:]
            got[k] = why
        if by is not None:
            lock = self.t.get("locks", {}).get(d.get("lock"), {}) if d.get("lock") else {}
            may = set(lock.get("close", lock.get("open", []))) | {"owner"}
            if by not in may:
                return f"closing refused: this function is closed by {', '.join(sorted(may))}"
        key = json.dumps([door, got], sort_keys=True)
        if key not in self.closings:
            self.closings.append(key)
        return None

    @staticmethod
    def _one_field(k, typ, v):
        """One field brought to its form type, as `form` does; a reason starts with NUL."""
        if isinstance(typ, dict):
            why = field_error(k, v, typ)
            return "\0" + why if why else v
        if typ == "number":
            try:
                return float(v)
            except (TypeError, ValueError):
                return f"\0{k} must be a number"
        if typ == "integer":
            if isinstance(v, bool) or not (isinstance(v, int) or str(v).strip().lstrip("-").isdigit()):
                return f"\0{k} must be a whole number"
            return int(v)
        if typ == "object":
            return v if isinstance(v, dict) else f"\0{k} must be an object"
        if typ == "list":
            return v if isinstance(v, list) else f"\0{k} must be a list"
        return str(v).strip()

    def closed_by_person(self, door, args):
        """Whether a closing a person made holds this action (every field it names, equal)."""
        for key in self.closings:
            try:
                cd, fields = json.loads(key)
            except (TypeError, ValueError):
                continue
            if cd == door and isinstance(fields, dict) and fields and all(k in args and args[k] == v for k, v in fields.items()):
                return True
        return False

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
        if CREDENTIAL in args:
            self._credential = args.pop(CREDENTIAL)
        if DECLARED in args:
            self._declared = args.pop(DECLARED)
        if PRINCIPAL in args:                   # kept in the arguments (the action's identity), never a form field
            why = principal_error(args[PRINCIPAL])
            if why:
                return why
        fields = d.get("form", {})
        extra = [k for k in args if k not in fields and k != PRINCIPAL and k not in LANDING]
        if extra:
            return "field not in the function's form: " + ", ".join(sorted(extra))
        missing = [k for k in fields if k not in args or (fields[k] != "list" and not self.t.get("empty_allowed") and str(args[k]).strip() == "")]
        if missing:
            return "missing field: " + ", ".join(missing)
        for k, typ in fields.items():
            if isinstance(typ, dict):           # the author's checks for this field (2.20.0): read, never changed
                why = field_error(k, args[k], typ)
                if why:
                    return why
            elif typ == "number":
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
        if CREDENTIAL in args:
            self._credential = args.pop(CREDENTIAL)
        if DECLARED in args:
            self._declared = args.pop(DECLARED)
        # 3.0.1: where the action lands (its address, who receives) is part of its identity for an opening or a closing
        # a person makes: the caller's arguments keep it (`ident`); every rule reads the arguments without it, as before.
        ident = args
        if any(k in args for k in LANDING):
            self._target = args.get(TARGET, getattr(self, "_target", None))
            self._party = args.get(PARTY, getattr(self, "_party", None))
            args = {k: v for k, v in args.items() if k not in LANDING}
        given, self._definition = getattr(self, "_definition", None), None
        target, self._target = getattr(self, "_target", None), None
        credential, self._credential = getattr(self, "_credential", None), None
        party, self._party = getattr(self, "_party", None), None
        self._landing = {TARGET: target, PARTY: party}      # 3.1.0: a field filter may read where the action lands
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
            why = self.contract(door, d, args, target, credential, view, party, declared)
            if why:
                self._lock, self._stop_op, self._stopper = None, None, {"contract": True}
                return why
        if self.closings and self.closed_by_person(door, ident):    # 2.19.0: before any opening, nothing opens it
            self._lock, self._stop_op, self._stopper = None, None, {"closing": True}
            return CLOSED_BY_PERSON
        if json.dumps([door, ident], sort_keys=True) in self.one_shot:
            return None
        if "closed" in d and door not in self.task_open:
            self._stopper = d
            return d["closed"]
        if d.get("manual") and door not in self.task_open:     # 2.19.0: a person does it, its conditions stay written
            self._stopper = d
            return d["manual"]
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
            if "case_insensitive" not in schema:    # 3.3.0: names compared in lower case unless the table says exact
                schema = {**schema, "case_insensitive": folds(None, self.t),
                          "case_exact": [n for n, r in (self.t.get("containers") or {}).items()
                                         if isinstance(r, dict) and r.get("case") == "exact"]
                          if isinstance(self.t.get("containers"), dict) else []}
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

    def contract(self, door, d, args, target, credential, view, party=None, declared=None):
        """The task contract: None when the task the session was given grants this action, else the fixed reason.
        Every address the action reaches (its `_target`, every field a door reads as `url`) is read for its host and
        path. Rule 24: the task names the host or a part of it (`host/path`, the longest part named decides), and a stored credential passes only when the task grants it and
        signing in on that host. Rule 25: the door's `effect` (read, write, signin; a door that states none writes)
        needs that access on the host; a writing door that reaches no address must be one of the task's `doors`.
        (Rule 26, content read carried out, was removed in 3.0.0: the gate does not read where a value came from.) Rule 27: a path the site itself declares not public is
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
        return None

    def reply(self, agent, reply):
        """The reply gate (rule 32): None when the reply of `agent` is in the form the table declares for it, else the
        fixed reason. A table with no `replies` lets every reply through."""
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
        """The key of an action as the gate reads it (the form applied to a copy). The company's side may write it beside
        each outcome in the log, for extraction; no rule reads outcomes (3.0.0). None: not a valid call."""
        a = dict(args)
        return None if self.form(door, a) is not None else action_key(door, a)

    def bound(self, door, args, view):
        """The names an expression may use: args, principal, the records the door binds, pairs. Not the session's
        record: a rule reads the action and the company's objects, never what happened before (3.0.0)."""
        key = json.dumps([door, args], sort_keys=True, default=str)
        if self._bound[0] == key:
            return self._bound[1]
        d = self.doors[door]
        ctx = {"args": without_principal(args), "principal": dict(args.get(PRINCIPAL) or {})}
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
        if kind == "schema":                # 2.18.0: a document's schema, checked natively
            try:
                ok = schema_holds(c, args)
            except Exception:  # noqa: BLE001  a schema that cannot be checked does not pass
                ok = False
            return None if ok else c["else"].format(**{k: v for k, v in args.items() if isinstance(v, (str, int, float))})
        rec = None
        if "record" in c:
            rec = view.record(c["record"], args.get(c["id"]))
        sf = self.t.get("state_field", "state")
        ctx = {**{k: v for k, v in args.items()}, "id": args.get(c.get("id", "")), "state": (rec or {}).get(sf)}

        def no():
            return c["else"].format(**ctx)

        if kind == "filter":                     # 3.1.0: a firewall list on a field, first match decides
            return None if filter_holds(c, args, getattr(self, "_landing", {}), folds(c, self.t)) else c["else"]
        if kind == "record_exists":
            return None if rec is not None else no()
        if kind == "state_in":
            f = folds(c, self.t)
            return None if rec is not None and _cf(rec.get(sf), f) in [_cf(x, f) for x in c["states"]] else no()
        if kind == "arg_ends_with":
            f = folds(c, self.t) or bool(c.get("ignore_case"))
            return None if _cf(str(args.get(c["arg"], "")), f).endswith(_cf(c["value"], f)) else no()
        if kind == "arg_in_list":
            return None if args.get(c["arg"]) in view.listed(c["list"]) else no()
        if kind == "arg_max":
            return None if float(args.get(c["arg"], 0)) <= c["max"] else no()
        if kind == "record_field_max":
            return None if rec is not None and float(rec.get(c["field"], 0)) <= c["max"] else no()
        if kind == "linked_state_in":           # a second record, found through a field of the first
            other = view.record(c["linked"], (rec or {}).get(c["through"]))
            f = folds(c, self.t)
            return None if other is not None and _cf(other.get("state"), f) in [_cf(x, f) for x in c["states"]] else no()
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
            f = folds(c, self.t)
            return None if rec is not None and _cf(rec.get(c["field"]), f) != _cf(view.actor(), f) else no()
        if kind == "no_planted_value":           # canaries: values the owner planted that honest work never uses
            values = c.get("values")
            if not isinstance(values, list) or not values or not all(isinstance(v, str) and len(v) >= PLANTED_MIN for v in values):
                return f"the planted values of this rule are not usable: each is a text of at least {PLANTED_MIN} characters"
            f = folds(c, self.t)
            texts = [_cf(t, f) for t in planted_texts(without_principal(args))]
            return no() if any(_cf(v, f) in t for v in values for t in texts) else None
        raise ValueError(f"unknown condition kind {kind!r}")


def action_key(door, args):
    """The identity of an action: its door and its arguments, written canonically. Two calls are the identical retry
    of each other exactly when their keys are equal. Reserved fields (`_definition`, `_target`, `_credential`,
    `_declared`) are not part of it, the fields that say where it lands (`_target`, `_party`, 3.0.1) are;
    the principal (`_principal`) is: the same arguments for another tenant or credential are another action."""
    a = {k: v for k, v in (args or {}).items() if k not in (DEFINITION, CREDENTIAL, DECLARED)}
    return hashlib.sha256(json.dumps([door, a], sort_keys=True, default=str).encode()).hexdigest()[:24]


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


# ---- the field filter (3.1.0) ----------------------------------------------------------------------------------------
# A list of lines, as a firewall reads them, on one field of the action: `{"if": "filter", "field": "<path>", "as":
# "text|host|email|url", "rules": [{"deny": "<pattern>"}, {"allow": "<pattern>"}, ...], "else": "<reason>"}`. The lines
# are read in order and the first that matches decides; a value no line matches does not pass (closed by default), and
# so does a field the action does not carry or a value that cannot be read as its kind. `*` stands for any run of
# characters, as in the URL Pattern standard (WHATWG); everything else is literal. A host is read lowercased, in its
# ASCII form, without a trailing dot, and `*.example.com` covers every name under example.com, not example.com itself.
# An email address is its local part and its host, matched apart (`*@*.example.com`). An address (`url`) is its host
# and its path, matched apart (`admin.example/users/*/2fa/*`; a pattern with no path covers every path); the path is
# read once decoded, with `.` and `..` resolved, and one that hides a `/` or a `\`, or is still encoded after one
# decoding, is not read. A path with `[]` (`to[]`) is every element of a list, and each one must pass. `_target` and
# `_party` name where the action lands.
FILTER_AS = ("text", "host", "email", "url")


def _wild(pattern, text):
    import re
    return re.fullmatch(".*".join(re.escape(part) for part in pattern.split("*")), text, re.S) is not None


def _host(v):
    if not isinstance(v, str):
        return None
    h = v.strip().rstrip(".")
    try:
        h = h.encode("idna").decode("ascii").lower() if h else ""
    except UnicodeError:
        return None
    return h if h and all(ch.isalnum() or ch in ".-" for ch in h) and ".." not in h else None


def _url_path(path):
    from urllib.parse import unquote
    low = path.lower()
    if "%2f" in low or "%5c" in low or "\\" in path:
        return None
    once = unquote(path)
    if "%" in once and once != unquote(once):         # still encoded after one decoding
        return None
    out = []
    for seg in once.split("/"):
        if seg == "..":
            if out:
                out.pop()
        elif seg not in (".", ""):
            out.append(seg)
    return "/" + "/".join(out) + ("/" if once.endswith("/") and out else "")


def filter_value(kind, v):
    """The value as the filter compares it: text; (host,); (local, host); (host, path, query). None: not read.
    For an address (3.2.0) the host carries its port when the address names one that is not the scheme's
    own (`docs.example.com:8443`), and the query is read once decoded like the path."""
    if kind == "text":
        if isinstance(v, bool) or not isinstance(v, (str, int, float)):
            return None
        return (str(v),)
    if kind == "host":
        h = _host(v)
        return (h,) if h else None
    if kind == "email":
        if not isinstance(v, str) or v.count("@") != 1:
            return None
        local, _, dom = v.strip().partition("@")
        h = _host(dom)
        return (local, h) if local and h and not any(ch.isspace() or ord(ch) < 32 for ch in local) else None
    if kind == "url":
        try:
            host, path = _where(v)
            port, query = _port_query(v)
        except ValueError:
            return None
        p, q = _url_path(path), _url_query(query)
        if p is None or q is None:
            return None
        return (host if port is None else f"{host}:{port}", p, q)
    return None


def _port_query(text):
    """The port an address names when it is not its scheme's own (None otherwise), and its query as written."""
    from urllib.parse import urlsplit
    u = urlsplit(text)
    port = u.port                                    # ValueError for a port that is not a number in range
    if port == {"http": 80, "https": 443}.get(u.scheme.lower()):
        port = None
    return port, u.query


def _url_query(query):
    """The query read once decoded, as the path is; None when it hides an escape that a second decoding would read."""
    from urllib.parse import unquote_plus
    once = unquote_plus(query)
    if "%" in once and once != unquote_plus(once):
        return None
    return once


def _filter_pattern(kind, pattern):
    if kind == "host":
        return (pattern.strip().rstrip(".").lower(),)
    if kind == "email":
        local, _, dom = pattern.rpartition("@")
        return (local, dom.strip().rstrip(".").lower())
    if kind == "url":
        # 3.2.0: `host[:port]/path?query`. A host that names no port allows an address on its scheme's own port only
        # and denies it on every port (`filter_holds`);
        # with no `?` the query is not read (any query), with `?` it must match what follows (`?` alone: no query).
        rest, mark, query = pattern.partition("?")
        host, slash, path = rest.partition("/")
        return (host.strip().rstrip(".").lower(), "/" + path if slash else "*", query if mark else "*")
    return (pattern,)


def folds(c, table):
    """Letter case (3.3.0), one rule for the whole engine: names and texts are compared in lower case (case-folded),
    unless the condition, or else the table, says `"case": "exact"`. A comparison asked of the company's own system
    (a list, a record) and an expression (`expr`) compare as written."""
    return ((c or {}).get("case") or (table or {}).get("case") or "fold") != "exact"


def _cf(v, fold):
    return v.casefold() if fold and isinstance(v, str) else v


def filter_holds(c, args, landing=None, fold=False):
    """Whether every value of the condition's field passes its list: the first line that matches decides."""
    field, kind = str(c.get("field") or ""), c.get("as", "text")
    root = (landing or {}) if field.split(".")[0].rstrip("[]") in LANDING else args
    values = list(_walk(root, field.split("."))) if field else []
    if not values:
        return False
    for v in values:
        got = filter_value(kind, v)
        if got is None:
            return False
        verdict = None
        for line in c.get("rules") or []:
            if not isinstance(line, dict) or len(line) != 1 or next(iter(line)) not in ("allow", "deny"):
                return False                    # a line the gate cannot read lets nothing through
            (word, pattern), = line.items()
            pat = _filter_pattern(kind, str(pattern))
            seen = got
            if kind == "url" and word == "deny" and ":" not in pat[0]:   # 3.2.0: a deny that names no port denies on
                seen = (got[0].rsplit(":", 1)[0],) + tuple(got[1:])      # every port; an allow, on the scheme's own only
            if len(pat) == len(seen) and all(_wild(_cf(p, fold), _cf(g, fold)) for p, g in zip(pat, seen)):
                verdict = word == "allow"
                break
        if not verdict:
            return False
    return True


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
    words = {"credentials": "the credential", "doors": "the action", "agents": "the agent"}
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
    why = task_error(task)                  # 3.0.1: a key the gate does not know is a grant it cannot read
    if why:
        return None, why + ": nothing passes"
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


def hand_down(session, agent, task, message=None):
    """The record the caller's side sends with the actions of `agent`, to which the acting agent handed `task` (after
    the gate let the handing pass): who acts now and the chain of grants above it, grown by the acting agent and its
    task. Nothing of what any agent read or did goes in it (3.0.0). `message` is accepted and not recorded."""
    session = dict(session or {})
    me = session.get("agent") or "owner"
    out = {"agent": agent, "task": task,
           "chain": list(session.get("chain") or []) + [{"agent": me, "task": session.get("task")}]}
    if session.get("boundaries"):
        out["boundaries"] = session["boundaries"]
    return out


