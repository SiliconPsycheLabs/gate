"""HL7 FHIR R4 resources read by the gate (4.11.0, `"message": "fhir-r4"`).

A resource (JSON) is checked against the official definitions of FHIR R4 4.0.1 (`standards/fhir_r4.json`, built from
the official StructureDefinitions of hl7.org): a `resourceType` of R4; every
element one the definition of its type has (an unknown element does not pass); each element's cardinality (a single
value or a list, the minimum present); its type (a resource, a datatype, a backbone element, a choice `value[x]` written
as `valueQuantity`); each primitive in its JSON type and the official regular expression of its type (date, dateTime,
id, code, uri...); a `code` with a required binding to a closed value set in that value set (`Patient.gender`,
`Observation.status`); no empty object, list or text; contained resources and the resources of a Bundle checked the
same way. FHIRPath invariants (the `constraint` of a definition) are not evaluated: what they say is written by the
table's author as rules where a rule needs it.

The view is the resource itself, as written: the table names its elements (`resourceType`, `subject`, `code`).
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

try:
    from .messages import Invalid
except ImportError:
    from messages import Invalid

HERE = Path(__file__).resolve().parent / "standards"
MAX_DEPTH = 64
NUMBER_TYPES = {"integer", "positiveInt", "unsignedInt", "integer64"}


@lru_cache(maxsize=1)
def spec():
    return json.loads((HERE / "fhir_r4.json").read_text(encoding="utf-8"))


NOT_SPACE = "\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x21-\\U0010ffff"      # every character but space, tab, LF, CR


@lru_cache(maxsize=None)
def _regex(t):
    """The official expression, read as XML Schema reads it: `\\s` is space, tab, CR and LF only, so `\\S` takes every
    other character (a no-break space is text in a FHIR string)."""
    rx = spec()["primitives"].get(t)
    if not rx:
        return None
    out, i, inside = "", 0, False
    while i < len(rx):
        c = rx[i]
        if c == "\\" and i + 1 < len(rx):
            pair = rx[i:i + 2]
            if pair == "\\s":
                out += " \\t\\n\\r" if inside else "[ \\t\\n\\r]"
            elif pair == "\\S":
                out += NOT_SPACE if inside else "[^ \\t\\n\\r]"
            else:
                out += pair
            i += 2
            continue
        if c == "[" and not inside:
            inside = True
        elif c == "]" and inside:
            inside = False
        out += c
        i += 1
    return re.compile(out)


@lru_cache(maxsize=None)
def _children(type_name, base):
    """The elements directly under `base` in the definition of `type_name`: name -> (path, definition)."""
    out = {}
    pre = base + "."
    for path, d in spec()["types"][type_name].items():
        if path.startswith(pre) and "." not in path[len(pre):]:
            out[path[len(pre):]] = (path, d)
    return out


def _no_duplicates(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise Invalid(f"FHIR: the key {k} is written twice")
        seen[k] = v
    return seen


def read(text):
    try:
        res = json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError as e:
        if isinstance(e, Invalid):
            raise
        raise Invalid(f"FHIR: not JSON ({str(e)[:80]})") from None
    if not isinstance(res, dict):
        raise Invalid("FHIR: a resource is a JSON object")
    _resource(res, "", 0)
    return res


def _resource(res, at, depth):
    rt = res.get("resourceType") if isinstance(res, dict) else None
    if rt not in spec()["resources"]:
        raise Invalid(f"FHIR{at and ' ' + at}: resourceType {rt!r} is not a resource of FHIR R4")
    _object(res, rt, rt, at or rt, depth + 1, root=True)


def _object(obj, type_name, base, at, depth, root=False):
    if depth > MAX_DEPTH:
        raise Invalid(f"FHIR {at}: nested deeper than {MAX_DEPTH}")
    if not isinstance(obj, dict) or not obj:
        raise Invalid(f"FHIR {at}: an object with at least one element is expected")
    kids = _children(type_name, base)
    choice = {n[:-3]: n for n in kids if n.endswith("[x]")}
    present = set()
    for key, v in obj.items():
        if root and key == "resourceType":
            continue
        name, prim_ext = (key[1:], True) if key.startswith("_") else (key, False)
        elem, t_fixed = kids.get(name), None
        if elem is None:
            for pre, full in choice.items():
                if name.startswith(pre) and name[len(pre):len(pre) + 1].isupper():
                    cand = name[len(pre):]
                    types = kids[full][1].get("types", [])
                    t_fixed = next((t for t in types if t[:1].upper() + t[1:] == cand), None)
                    if t_fixed:
                        elem, name = kids[full], full
                    break
        if elem is None:
            raise Invalid(f"FHIR {at}.{key}: not an element of {base}")
        present.add(name)
        path, d = elem
        if prim_ext:                                    # `_birthDate`: the id and extensions of a primitive
            for x in (v if isinstance(v, list) else [v]):
                if x is not None:
                    _object(x, "Element", "Element", f"{at}.{key}", depth + 1)
            continue
        many = d.get("max") != "1"
        if many != isinstance(v, list):
            raise Invalid(f"FHIR {at}.{key}: {'a list' if many else 'a single value'} is expected")
        vals = v if many else [v]
        if many:
            if not v:
                raise Invalid(f"FHIR {at}.{key}: an empty list")
            if d["max"] not in ("*",) and len(v) > int(d["max"]):
                raise Invalid(f"FHIR {at}.{key}: at most {d['max']}")
        for i, x in enumerate(vals):
            _value(x, d, path, type_name, t_fixed, f"{at}.{key}" + (f"[{i}]" if many else ""), depth, root and name == "id")
    for name, (path, d) in kids.items():
        if d.get("min", 0) >= 1:
            n = name[:-3] if name.endswith("[x]") else name
            if name not in present and not any(k == n or k == "_" + n or (name.endswith("[x]") and k.startswith(n)
                                                                           and k[len(n):len(n) + 1].isupper())
                                               for k in obj):
                raise Invalid(f"FHIR {at}.{n}: required and missing")


def _value(x, d, path, type_name, t_fixed, at, depth, resource_id):
    types = [t_fixed] if t_fixed else d.get("types", [])
    if "ref" in d:                                      # contentReference: the same backbone, again
        ref = d["ref"]
        owner = ref.split(".")[0]
        return _object(x, owner if owner in spec()["types"] else type_name, ref, at, depth + 1)
    if len(types) != 1:
        raise Invalid(f"FHIR {at}: the type is not given")
    t = types[0]
    if t in ("BackboneElement", "Element") and path != t:
        return _object(x, type_name, path, at, depth + 1)
    if t == "Resource":
        return _resource(x, at, depth + 1)
    if t.startswith("http://hl7.org/fhirpath/System."):
        t = "id" if resource_id else ("uri" if path.endswith(".url") else "string")
        if t == "string" and isinstance(x, str) and x:
            return None
    if t in spec()["primitives"]:
        return _primitive(x, t, d, at)
    if t in spec()["types"]:
        return _object(x, t, t, at, depth + 1)
    raise Invalid(f"FHIR {at}: type {t} is not one the gate reads")


def _primitive(x, t, d, at):
    if t == "boolean":
        ok = isinstance(x, bool)
    elif t in NUMBER_TYPES:
        ok = isinstance(x, int) and not isinstance(x, bool) and bool(_regex(t).fullmatch(str(x)))
    elif t == "decimal":
        ok = isinstance(x, (int, float)) and not isinstance(x, bool)
    elif t == "xhtml":
        ok = isinstance(x, str) and x.lstrip().startswith("<div")
    else:
        rx = _regex(t)
        ok = isinstance(x, str) and x != "" and (rx is None or bool(rx.fullmatch(x)))
    if not ok:
        raise Invalid(f"FHIR {at}: not a valid {t}")
    if "codes" in d and x not in d["codes"]:
        raise Invalid(f"FHIR {at}: {x!r} is not a code of its required value set")
