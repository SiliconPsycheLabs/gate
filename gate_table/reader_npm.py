"""npm packages, npx runs and MCP servers added to Claude Code, read into operations. Software, holds no rule of its own.

    read_npm(line, schema) -> {(operation, container, part), ...}

The supply-chain side of an agent's work: what it installs, what it runs straight from the registry, and which MCP
servers it adds to its own harness. Same pattern as `reader_pip`.

`schema["packages"]` is the table's list of what may be installed or run, `{name: [versions]}`, and
`schema["flags"]` the options it lets through. For each package the reader takes the version npm would choose among
the listed ones (the highest the spec accepts; a pre-release only when the spec names it exactly), and reads:

- `npm install|i|add`, `pnpm add`, `yarn add`, `bun add` -> `("install", "packages", "<name>@<version>")`, or
  `<name>@none` when no listed version fits (the table has no such part, so it does not pass);
- `npx`, `pnpm dlx`, `yarn dlx`, `bunx` -> `("run", "packages", "<name>@<version>")` and, for each argument passed to
  the program, `("arg", "arguments", "<name> <argument>")`: what a server is pointed at (a folder, a host) is part
  of the decision;
- `claude mcp add [-s scope] <name> -- <command ...>` -> `("add", "mcp_servers", "<name>")`,
  `("scope", "mcp_scopes", "<scope>")` (`local` when not given) and the operations of the command, which must be one
  of the runners above; `claude mcp add --transport http|sse <name> <url>` -> the first two and
  `("connect", "mcp_urls", "<url>")`;
- `("flag", "options", "<option>")` for each option.

What the reader does not read raises `ValueError` and does not pass: a git, file, URL, tarball or alias spec
(`user/repo`, `github:`, `file:`, `npm:`, `./x`, `x.tgz`), a name npm would not publish, an option with a value
(`--registry=...`, `-p`), an environment variable or header given to an MCP server (`-e`, `-H`: a secret on a command
line is not something to approve by pattern), a range form other than exact, `^`, `~`, `>=` and `latest`, a
lockfile install with no package named, any other command.
"""
import re
import shlex

_NAME = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
_VER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
_INSTALL = (["npm", "install"], ["npm", "i"], ["npm", "add"], ["pnpm", "add"], ["yarn", "add"], ["bun", "add"])
_RUN = (["npx"], ["pnpm", "dlx"], ["yarn", "dlx"], ["bunx"])
_SCOPES = ("local", "project", "user")


def _version(text):
    m = _VER.match(text)
    if not m:
        raise ValueError(f"not a version: {text}")
    pre = m.group(4)
    # A pre-release sorts below its release; numeric identifiers compare as numbers, others as text.
    key = tuple(int(x) for x in m.group(1, 2, 3))
    prekey = (1,) if pre is None else (0,) + tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return key + prekey, pre is not None


def _fits(spec, version):
    """Whether npm's range `spec` accepts `version` (a listed version, as text)."""
    v, is_pre = _version(version)
    if spec in ("", "latest", "*"):
        return not is_pre
    if _VER.match(spec):
        return v == _version(spec)[0]
    m = re.match(r"^(\^|~|>=)(\d+\.\d+\.\d+)$", spec)
    if not m:
        raise ValueError(f"a range the reader does not read: {spec}")
    if is_pre:
        return False
    op, base = m.groups()
    lo = _version(base)[0]
    if v < lo:
        return False
    a, b, c = lo[:3]
    if op == ">=":
        return True
    if op == "~":
        return v[:2] == (a, b)
    if a:                                   # ^1.2.3: same major
        return v[0] == a
    if b:                                   # ^0.2.3: same minor
        return v[:2] == (0, b)
    return v[:3] == (0, 0, c)               # ^0.0.3: that patch only


def _spec(word):
    """`name`, `name@spec`, `@scope/name@spec` -> (name, spec)."""
    if word.startswith((".", "/", "~")) or word.endswith((".tgz", ".tar.gz")) or ":" in word:
        raise ValueError(f"a path, link, URL or alias: {word}")
    at = word.find("@", 1)
    name, spec = (word, "") if at < 0 else (word[:at], word[at + 1:])
    if not _NAME.match(name):
        raise ValueError(f"a name the reader does not read (a git shorthand, a path, a name npm would not publish): {word}")
    return name, spec


def _pick(name, spec, schema):
    fits = [v for v in schema["packages"].get(name, []) if _fits(spec, v)]
    return f"{name}@{max(fits, key=lambda v: _version(v)[0])}" if fits else f"{name}@none"


def _flag(word, schema, ops):
    if "=" in word or word not in schema.get("flags", []):
        raise ValueError(f"an option the reader does not read: {word}")
    ops.add(("flag", "options", word))


def _install(words, schema, ops):
    n = 0
    for w in words:
        if w.startswith("-"):
            _flag(w, schema, ops)
            continue
        name, spec = _spec(w)
        ops.add(("install", "packages", _pick(name, spec, schema)))
        n += 1
    if not n:
        raise ValueError("nothing to install")


def _run(words, schema, ops):
    i = 0
    while i < len(words) and words[i].startswith("-"):      # the runner's own options come before the package
        _flag(words[i], schema, ops)
        i += 1
    if i == len(words):
        raise ValueError("nothing to run")
    name, spec = _spec(words[i])
    part = _pick(name, spec, schema)
    ops.add(("run", "packages", part))
    for a in words[i + 1:]:
        ops.add(("arg", "arguments", f"{name} {a}"))


def _mcp_add(words, schema, ops):
    scope, transport, rest = "local", "stdio", []
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--":
            rest += words[i:]
            break
        if w in ("-s", "--scope", "-t", "--transport") and i + 1 < len(words):
            if w in ("-s", "--scope"):
                scope = words[i + 1]
            else:
                transport = words[i + 1]
            i += 2
            continue
        if w.startswith("-"):
            raise ValueError(f"an option of `claude mcp add` the reader does not read: {w}")
        rest.append(w)
        i += 1
    if scope not in _SCOPES:
        raise ValueError(f"a scope the reader does not read: {scope}")
    if not rest or rest[0] == "--":
        raise ValueError("an MCP server with no name")
    name, rest = rest[0], rest[1:]
    if not re.match(r"^[A-Za-z0-9_-]+$", name):
        raise ValueError(f"an MCP server name the reader does not read: {name}")
    ops.add(("add", "mcp_servers", name))
    ops.add(("scope", "mcp_scopes", scope))
    if transport in ("http", "sse"):
        if len(rest) != 1 or not re.match(r"^https://[^\s/@]+(/\S*)?$", rest[0]):
            raise ValueError("a remote MCP server is one https URL, with no credentials in it")
        ops.add(("connect", "mcp_urls", rest[0]))
        return
    if transport != "stdio":
        raise ValueError(f"a transport the reader does not read: {transport}")
    if rest[:1] == ["--"]:
        rest = rest[1:]
    head = next((h for h in _RUN if rest[:len(h)] == h), None)
    if head is None:
        raise ValueError("a local MCP server is started by a runner the reader reads (npx, pnpm dlx, yarn dlx, bunx)")
    _run(rest[len(head):], schema, ops)


def read_npm(line, schema):
    try:
        words = shlex.split(line) if isinstance(line, str) else None
    except ValueError as e:
        raise ValueError(f"a line the reader does not split: {e}") from None
    if not words:
        raise ValueError("an empty command")
    ops = set()
    if words[:3] == ["claude", "mcp", "add"]:
        _mcp_add(words[3:], schema, ops)
        return ops
    head = next((h for h in _INSTALL if words[:len(h)] == h), None)
    if head is not None:
        _install(words[len(head):], schema, ops)
        return ops
    head = next((h for h in _RUN if words[:len(h)] == h), None)
    if head is not None:
        _run(words[len(head):], schema, ops)
        return ops
    raise ValueError("not an npm install, a registry run or an MCP server added to Claude Code")
