"""The fields a table of today's engine read with a translator, written as version 4 lines on the value.

Version 4 reads no shell, no SQL, no path and no options: a value is compared as it is. What the translator protected
is said with lines, from the table's own `containers`, so the conversion adds nothing and opens nothing:

- `path_read`, `path_write`, `path_delete`: the containers that allow the operation, most specific first (a deny inside
  an allow comes before it), each as the path itself or a path under it; a path with `/..` in it is denied first,
  since the value is not resolved. Names are compared in lower case unless a folder says `"case": "exact"`;
- `target`, `masscan_target`, `target_url`: an IPv4 or IPv6 address inside a network the table names (CEL `matches`,
  the network written as the pattern of its addresses) or a host the table names, alone or as the host of a URL with
  nothing between `://` and the host, or the exact range a container names;
- `url`: a web address whose host is one the table opens (`{"connect": true}`) or a target container; `text`: plain
  words, no line;
- every other reader (a shell line, a patch, a query, the options of a program, scripts): the value goes to a person,
  except an empty value for options and a value the table lists on its own (`<reader>: {"use": [...]}`), which passes.

A tool the table had confirmed by a person (`confirm.tools`) asks a person, opened by the roles of the `confirm` lock.
A field today's table let through because a machine around the agent fenced it (a shell line "recorded; the machine
fences it") is named with `--shell tool.field`: the gate keeps no sandbox, so its value goes to a person like any
other shell line.
"""
import ipaddress
import json
import re

PATHS = {"path_read": "read", "path_write": "write", "path_delete": "delete"}
TARGETS = ("target", "masscan_target", "target_url")
FREE = ("plain", "free", "")
# a port written after a host: 1 to 65535, digits only (`:99999` and `:0` are not ports)
PORT = r"(:(6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3}))?"
# a recipient written plainly: letters, digits, `.`, `_` and `-`, one `@`; no `+` (a server with a delimiter delivers
# `ceo+x@` to `ceo`), no quotes, no display name, no list in one value
PLAIN_ADDRESS = r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$"
OCT = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
HEX = "[0-9a-f]{1,4}"


def _ip4(net):
    a = str(net.network_address).split(".")
    full, rest = divmod(net.prefixlen, 8)
    parts = [a[i].replace(".", "") for i in range(full)]
    if rest:
        base, n = int(a[full]), 2 ** (8 - rest)
        parts.append("(" + "|".join(str(v) for v in range(base, base + n)) + ")")
    parts += [OCT] * (4 - len(parts))
    return r"\.".join(parts)


def _hextet(v):
    return "0{1,4}" if v == 0 else "0{0,%d}%x" % (4 - len("%x" % v), v)


def _ip6(net):
    if net.prefixlen % 16:
        raise ValueError(f"{net}: an IPv6 network is written on whole groups of 16 bits")
    n = net.prefixlen // 16
    g = [int(x, 16) for x in net.network_address.exploded.split(":")]
    at = [(_hextet(g[i]) if i < n else HEX) for i in range(8)]
    forms = [":".join(at)]
    for i in range(8):                       # `::` standing for the groups i .. i+z-1, all zero where the network is
        for z in range(1, 9 - i):
            if any(g[j] for j in range(i, min(i + z, n))):
                continue
            forms.append(":".join(at[:i]) + "::" + ":".join(at[i + z:]))
    return "(" + "|".join(sorted(set(forms))) + ")"


def _net(key):
    try:
        net = ipaddress.ip_network(key, strict=False)
    except ValueError:
        return None
    return net


DRIVE = re.compile(r"^[A-Za-z]:[\\\\/]")


def _forms(p):
    """(the path, its prefix for what is under it), once per separator a path may be written with."""
    if p == "/":
        return [("/", "/")]
    if DRIVE.match(p) or "\\" in p:
        a, b = p.replace("\\", "/"), p.replace("/", "\\")
        return [(a, a + "/"), (b, b + "\\")]
    return [(p, p + "/")]


class Readers:
    def __init__(self, t, shell=()):
        self.t = t
        self.shell = [x.partition(".") for x in shell]
        self.containers = t.get("containers") or {}
        self.sets = {}
        self.confirm = set((t.get("confirm") or {}).get("tools") or [])
        self.locks = t.get("locks") or {}
        self.schemas = t.get("schemas") or t.get("schema") or {}

    # ---------------------------------------------------------------- which field reads what

    def fields(self, name, d):
        form = d.get("form") or {}
        under = "arguments." if set(form) == {"arguments"} else ""
        out = {}
        for k, role in (self.t.get("roles") or {}).items():
            tool, _, field = k.partition(".")
            if tool == name and role not in FREE:
                out[under + field] = role
        for tool, _, field in self.shell:
            if tool == name:
                out[field] = "shell"
        for x in d.get("languages") or []:
            out[x["arg"]] = x["language"]
        if isinstance(d.get("target"), str):         # where the action leads, sent by the tool's own code: a field
            out["target"] = d["target"]
        if d.get("language") == "mail":              # a whole message: each of its fields as the mail reader read it
            at = d.get("arg") if d.get("arg") not in (None, "*") else ""
            for f, r in (("from", "mail_from"), ("to", "mail_to"), ("cc", "mail_to"), ("bcc", "mail_to"),
                         ("attachments", "mail_attach")):
                if at or f in form:
                    out[f"{at}.{f}" if at else f] = r
            return out
        if d.get("language"):
            arg = d.get("arg", "*")
            for f in ([k for k, typ in form.items() if typ == "string"] if arg == "*" else [arg]):
                out[f] = d["language"]
        return out

    # ---------------------------------------------------------------- the lines of each reader

    def _empty(self, reader):
        s = self.schemas.get(reader) if isinstance(self.schemas.get(reader), dict) else {}
        return bool(s.get("empty_is_none"))

    def paths(self, reader):
        """A path written from the root (`/...`, or `C:\\...` on Windows, with either separator), or (when the table
        names the folder the agent works in, `cwd`) relative to it. The value is not resolved, so what could make it
        mean another place is denied first: `..`, `./`, `//` (and their Windows forms)."""
        flag = PATHS[reader]
        held = sorted((k for k in self.containers if k.startswith("/") or DRIVE.match(k)),
                      key=lambda k: (-len(k.rstrip("/\\")), k))
        s = self.schemas.get(reader) if isinstance(self.schemas.get(reader), dict) else {}
        cwd = str(s.get("cwd") or self.schemas.get("cwd") or "").rstrip("/\\")
        odd = {"else": "a path is written plainly, without .., ./ or // (path_written)"}
        lines = [{"deny": {"contains": ["/..", "/./", "//", "\\..", "\\.\\", "\\\\"]}, **odd},
                 {"deny": {"starts_with": ["../", "./", "..\\", ".\\"]}, **odd},
                 {"deny": {"equals": [".", ".."]}, **odd}]
        for key in held:
            c, p = self.containers[key], key.rstrip("/\\") or "/"
            word = "allow" if c.get(flag) else "deny"
            why = {} if word == "allow" else {"else": f"{flag} is closed on the folder {p} ({flag}:{p})"}
            if c.get("case") == "exact":                 # this folder is matched only as written
                why["case"] = "exact"
            for at in _forms(p):
                lines.append({word: {"equals": at[0]}, **why})
                lines.append({word: {"starts_with": at[1]}, **why})
            if cwd and len(p) > len(cwd) and p[:len(cwd)] == cwd and p[len(cwd)] in "/\\":
                for at in _forms(p[len(cwd) + 1:]):      # the same place, written from the working folder
                    lines.append({word: {"equals": at[0]}, **why})
                    lines.append({word: {"starts_with": at[1]}, **why})
            elif cwd and p == cwd:                       # any other relative path is inside the working folder
                lines.append({word: {"expr": "!value.startsWith('/') && !value.startsWith('~') && value != '' && "
                                             "!value.matches('^[A-Za-z]:') && !value.startsWith('\\\\')"}, **why})
        if self._empty(reader):
            lines.append({"allow": {"equals": ""}})
        return {"rules": lines}             # names in lower case unless a folder says "case": "exact" (3.4.0)

    def _places(self):
        """(word, host pattern, exact range or None) for each container that says whether it is a target."""
        nets, hosts = [], []
        for k, c in self.containers.items():
            if not isinstance(c, dict) or "target" not in c:
                continue
            word, net = ("allow" if c["target"] else "deny"), _net(k)
            if net is None:
                hosts.append((len(k), word, k.lower().replace(".", r"\."), None))
            else:
                pat = _ip4(net) if net.version == 4 else _ip6(net)
                nets.append((net.version, -net.prefixlen, word, pat, k if net.num_addresses > 1 else None))
        nets.sort(key=lambda x: (x[0], x[1], x[2] != "deny"))
        hosts.sort(key=lambda x: (-x[0], x[1] != "deny"))
        return ([(w, p, r, v) for v, _, w, p, r in nets] + [(w, p, r, 0) for _, w, p, r in hosts])

    def targets(self):
        """An address or a host alone, or as the host of a URL (with nothing between `://` and the host, and a path only
        after a scheme: `10.10.0.5/16` is a range, not a path); an allowed range also as its exact text."""
        lines = [{"deny": {"contains": "@"}}]
        for word, pat, exact, version in self._places():
            host = rf"\[{pat}\]" if version == 6 else pat
            url = rf"[a-z][a-z0-9+.-]*://{host}{PORT}([/?#].*)?"
            bare = pat if version == 6 else rf"{pat}{PORT}"                  # a bare IPv6 address takes no port
            lines.append({word: {"expr": f"value.matches(r'(?i)^({url}|{bare})$')"}})
        return {"rules": lines + self._ranges()}

    def _ranges(self):
        """A network, a range or a list of targets (`192.168.56.0/25`, `192.168.56.10-20`, `a,b`): each piece inside a
        network or among the hosts the scope opens, and none reaching a network or host it closes. The pieces are read by `inNet` and `touchesNet` (4.5.0), never as a pattern."""
        opened, closed, hosts = [], [], []
        for k, c in self.containers.items():
            if not isinstance(c, dict) or "target" not in c:
                continue
            if _net(k) is None:
                if c["target"]:
                    hosts.append(k.lower())
            else:
                (opened if c["target"] else closed).append(str(_net(k)))
        if not opened and not hosts:
            return []
        form = "value.matches(r'^[0-9A-Za-z.:/,_-]+$') && (value.contains(',') || value.contains('/') || value.contains('-'))"
        lines = []
        if closed:
            touch = " || ".join(f'touchesNet(x, "{n}")' for n in closed)
            lines.append({"deny": {"expr": f"{form} && value.split(',').exists(x, {touch})"},
                          "else": "a network, range or list of targets reaches a host the scope closes"})
        inside = " || ".join([f"x.lowerAscii() in {json.dumps(sorted(hosts))}"] * bool(hosts)
                             + [f'inNet(x, "{n}")' for n in opened])
        lines.append({"allow": {"expr": f"{form} && value.split(',').all(x, {inside})"}})
        return lines

    def urls(self):
        """`url`: a web address whose host is one the table opens (`{"connect": true}`), with nothing between `://` and
        the host; an address, a network or a host written as a target container counts too."""
        lines = [{"deny": {"contains": "@"}}]
        hosts = sorted((k for k, c in self.containers.items() if isinstance(c, dict) and c.get("connect")),
                       key=lambda k: (-len(k), k))
        for h in hosts:
            net = _net(h)
            pat = (_ip4(net) if net.version == 4 else rf"\[{_ip6(net)}\]") if net else h.lower().replace(".", r"\.")
            lines.append({"allow": {"expr": f"value.matches(r'(?i)^https?://{pat}{PORT}([/?#].*)?$')"}})
        for word, pat, _, version in self._places():
            host = rf"\[{pat}\]" if version == 6 else pat
            lines.append({word: {"expr": f"value.matches(r'(?i)^https?://{host}{PORT}([/?#].*)?$')"}})
        return {"rules": lines}

    def mail_from(self):
        """The addresses the agent may send as (`{"send_as": true}`), exactly."""
        own = sorted(k for k, c in self.containers.items() if isinstance(c, dict) and c.get("send_as"))
        return {"type": "string", "rules": [{"allow": {"in": own}}] if own else [{"deny": {"wildcard": "*"}}],
                "else": "the mail goes out only from an address of the company"}

    def mail_to(self):
        """Each recipient: an address the table names, or one at a domain it opens (`{"send": true}`), except the
        addresses a domain keeps closed (`except`); written plainly (`PLAIN_ADDRESS`), one address, no display name. A
        field holds a list of recipients or one recipient (an MCP mail server's `to` is often one text): each is read."""
        lines = [{"deny": {"expr": f"!value.matches(r'{PLAIN_ADDRESS}')"},
                  "else": "a recipient is one address written plainly (letters, digits, . _ -)"}]
        for k, c in sorted(self.containers.items(), key=lambda kv: -len(kv[0])):
            if not isinstance(c, dict) or "send" not in c:
                continue
            word = "allow" if c["send"] else "deny"
            for x in c.get("except") or []:
                lines.insert(1, {"deny": {"equals": x}, "else": f"mail to {x} is closed"})
            lines.append({word: {"equals": k}} if "@" in k else {word: {"ends_with": "@" + k}})
        return {"list": True, "type": "string", "rules": lines}

    def mail_attach(self):
        """Each attachment: an object with a file name whose type the table opens (`{"attach": [...]}`)."""
        kinds = sorted({x for c in self.containers.values() if isinstance(c, dict) for x in c.get("attach") or []})
        name = {"required": True, "type": "string",
                "rules": [{"allow": {"ends_with": ["." + x for x in kinds]}}] if kinds else [{"deny": {"wildcard": "*"}}],
                "else": "this kind of attachment is not sent"}
        return {"list": "only", "type": "object", "fields": {"filename": name}, "other_keys": {"any": True, "list": True}}

    def to_a_person(self, reader):
        lines = []
        own = self.containers.get(reader)
        listed = own.get("use") if isinstance(own, dict) else None
        if reader == "nmap_scripts":
            listed = (self.containers.get("scripts_open") or {}).get("script")
        if reader.endswith("_options") or reader in ("nmap_scripts", "exiftool_flag"):
            lines.append({"allow": {"equals": ""}})
        if isinstance(listed, list) and listed:
            self.sets[reader] = sorted(set(listed))
            lines.append({"allow": {"in": {"set": reader}}})
        lines.append({"ask": {"wildcard": "*"}})
        flags = {"case": "exact"} if listed else {}      # a program's options keep their letter case (-p, -P)
        return {**flags, "rules": lines, "about": f"read by a person: the gate does not read a {reader} value"}

    def spec(self, reader):
        if reader in PATHS:
            return self.paths(reader)
        if reader in ("mail_from", "mail_to", "mail_attach"):
            return getattr(self, reader)()
        if reader in TARGETS:
            return self.targets()
        if reader == "url":
            return self.urls()
        if reader == "text":                         # plain words: no rule reads them
            return {"any": True}
        return self.to_a_person(reader)

    # ---------------------------------------------------------------- written on the tool

    @staticmethod
    def _place(fields, path, spec):
        head, _, rest = path.partition(".")
        f = fields.setdefault(head, {"any": True})
        if not rest:
            keep = {k: v for k, v in f.items() if k in ("required", "type", "min_length", "about", "else")}
            before = [x for x in f.get("rules") or [] if "deny" in x]     # the table's own denies come first
            if before:
                rest = spec.get("rules") or [{"allow": {"wildcard": "*"}}]
                spec = {**{k: v for k, v in spec.items() if k != "any"}, "rules": before + rest}
            if spec.get("rules") and any("allow" in x and "equals" in x["allow"] and x["allow"]["equals"] == ""
                                         for x in spec["rules"]):
                keep.pop("min_length", None)
            fields[head] = {**keep, **spec}
            return
        if "fields" not in f:
            keep = {k: v for k, v in f.items() if k in ("required", "type", "about")}
            f.clear()
            f.update({**keep, "type": "object", "fields": {}, "other_keys": {"any": True, "list": True}})
        Readers._place(f["fields"], rest, spec)

    def apply(self, name, d, out):
        for path, reader in sorted(self.fields(name, d).items()):
            self._place(out["fields"], path, self.spec(reader))
        n = (self.t.get("limits") or {}).get("recipients")
        at = d.get("arg") if d.get("arg") not in (None, "*") else ""
        if d.get("language") == "mail" and at:      # a message under one field: at least one recipient
            out.setdefault("conditions", []).append({"expr": " || ".join(
                f"(has(args.{at}.{f}) && size(args.{at}.{f}) > 0)" for f in ("to", "cc", "bcc")), "else": "a mail with no recipient"})
        if d.get("language") == "mail" and isinstance(n, int) and not at:
            count = " + ".join(f"(has(args.{f}) ? (type(args.{f}) == string ? 1 : size(args.{f})) : 0)"
                               for f in ("to", "cc", "bcc") if f in (d.get("form") or {}))
            out.setdefault("conditions", []).append({"expr": f"{count} <= {n}", "else": f"a mail goes to at most {n} recipients"})
            out["conditions"].append({"expr": f"{count} >= 1", "else": "a mail with no recipient"})
        if "shell" in self.fields(name, d).values():
            out["about"] = "a shell line or a patch: it goes to a person, the gate keeps no sandbox"
        if name in self.confirm:
            out["ask"] = "confirmed by a person before it runs"
            roles = (self.locks.get("confirm") or {}).get("open")
            if roles:
                out["opened_by"] = list(roles)
        if "sql" in self.fields(name, d).values():
            roles = sorted({r for c in self.containers.values() if isinstance(c, dict) and c.get("lock")
                            for r in (self.locks.get(c["lock"]) or {}).get("open", [c["lock"]])})
            if roles:
                out["opened_by"] = roles
