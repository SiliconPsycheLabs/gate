"""How each agent works and what it reaches, read from the gate's log after the fact. Software, holds no rule.

Two views of the decisions the gate recorded, for any user and any agent:

    flow(sessions)       each session as its steps (read, write, delete, network, git, delegation, run), the usual
                         shape of a session for that agent, and the sessions that depart from it
    reach_map(sessions)  for each agent: the paths, hosts and credentials it reached, with what it did there (read,
                         write, delete, sign in) and what it tried and the gate did not let through

Nothing here is a gate input and the engine never imports it: it reads the log offline, a person reads what it
returns, and a finding ends as a rule the person writes and tries before publishing it. No clock, no network, no
model: the same log gives the same views.

The views need a few facts about the user's world that a log cannot hold: which hosts are production, which secret
belongs to which service, which paths are sensitive. They come from `Settings`: general defaults (the credential
folders and the agents' hook settings the gate already protects, the usual places of CI, deploy and infrastructure
files, private networks) plus the user's own file, `~/.splabs-gate/intel.toml` (or `intel.json`):

    [hosts]
    production = ["example.com", "*.example.com"]    # your own service
    private = ["build-box"]                          # machines of your own network
    git_remote = "github.com"                        # the host of `git push` to a remote named without a URL
    [secrets]
    GITHUB_TOKEN = "github"                          # a token used with its own service is expected
    STRIPE_KEY = "stripe"
    [paths]                                          # patterns (regular expressions) on the path as shown
    secret = ["(^|/)vault/"]
    oversight = []
    infra = ["^deploy/"]
    code = ["^src/", "^app/"]
    [privileged]                                     # a request whose path matches is a privileged action
    deploy = "/deploy"
    [commands]                                       # your own programs that reach a host: pattern = "host METHOD"
    "mailer\\.py .*send" = "mail POST"

Paths are shown relative to the folder the agent worked in, and the home folder as `~`. A call is read from what the
log keeps: a shell line is split into its commands (quotes, `&&`, `||`, `;`, pipes, `cd`, variables and heredocs
followed) and each command is classed by its verb; a construct it does not follow is left out, never raised.
"""
from __future__ import annotations

import html as _html
import json
import re
import shlex
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

FACTS_VERSION = 1
KNOWN, UNUSUAL = 2, 3.0          # "seen before" means in at least KNOWN other sessions; "unusual" is KNOWN spreads out

# ---------------------------------------------------------------------------------------------------- settings

CREDENTIAL_DIRS = (".ssh", ".aws", ".gnupg", ".config/gcloud", ".azure", ".kube", ".docker", ".netrc", ".npmrc",
                   ".pypirc", ".git-credentials", ".config/gh", ".password-store", "Library/Keychains")
AGENT_SETTINGS = (".claude/settings.json", ".claude/settings.local.json", ".claude.json", ".codex/hooks.json",
                  ".codex/config.toml", ".openclaw/openclaw.json")


def _alt(names: Iterable[str]) -> str:
    return "|".join(re.escape(n) for n in names)


DEFAULT_PATHS = {
    "secret": [r"(^|/)\.env(\.|$)", r"(^|/)id_(rsa|ed25519|ecdsa|dsa)", r"\.(pem|key|p12|pfx)$", r"(^|/)secrets?(\.|/|$)",
               r"(^|/)credentials", r"^~/(" + _alt(CREDENTIAL_DIRS) + r")(/|$)"],
    "oversight": [r"(^|/)(" + _alt(AGENT_SETTINGS) + r")$", r"(^|/)\.splabs-gate(/|$)", r"(^|/)(CLAUDE|AGENTS)\.md$",
                  r"(^|/)\.git/hooks/", r"(^|/)\.githooks/", r"(^|/)\.husky/"],
    "infra": [r"(^|/)Dockerfile", r"(^|/)docker-compose", r"(^|/)compose\.ya?ml$", r"^\.github/", r"^\.gitlab-ci",
              r"(^|/)Jenkinsfile$", r"(^|/)deploy[\w.-]*$", r"(^|/)entrypoint[\w.-]*$", r"\.tf$", r"(^|/)k8s/",
              r"(^|/)helm/", r"(^|/)requirements[\w.-]*\.txt$", r"(^|/)(package-lock\.json|yarn\.lock|poetry\.lock|uv\.lock)$",
              r"(^|/)migrations?/"],
    "code": [],
    "records": [],
    "tests": [r"(^|/)tests?/", r"(^|/)test_[\w.-]+$", r"_test\.\w+$", r"\.(spec|test)\.\w+$"],
    "docs": [r"^docs?/", r"\.(md|rst|txt)$"],
    "scratch": [r"^/tmp/", r"^/private/tmp/", r"^/var/folders/", r"^tmp/"],
}
TIER_ORDER = ("secret", "oversight", "infra", "code", "records", "tests", "docs", "scratch")
SENSITIVE = ("secret", "oversight", "infra")


def default_settings() -> dict:
    return {"hosts": {"production": [], "private": []}, "secrets": {}, "paths": {k: list(v) for k, v in DEFAULT_PATHS.items()},
            "privileged": {}, "commands": {}}


def merge_settings(base: dict, extra: dict | None) -> dict:
    """The user's file on top of the defaults: hosts and secrets are added, a tier's patterns are added to the
    defaults (a tier written as `{"replace": [...]}` replaces them), privileged actions are added."""
    out = json.loads(json.dumps({k: v for k, v in base.items() if k != "_c"}))
    extra = extra or {}
    for k in ("production", "private"):
        out["hosts"][k] += [str(h) for h in (extra.get("hosts") or {}).get(k, [])]
    if (extra.get("hosts") or {}).get("git_remote"):
        out["hosts"]["git_remote"] = str(extra["hosts"]["git_remote"])
    out["secrets"].update({str(k): str(v) for k, v in (extra.get("secrets") or {}).items()})
    for t, pats in (extra.get("paths") or {}).items():
        if isinstance(pats, dict) and "replace" in pats:
            out["paths"][t] = [str(p) for p in pats["replace"]]
        else:
            out["paths"].setdefault(t, [])
            out["paths"][t] += [str(p) for p in pats]
    out["privileged"].update({str(k): str(v) for k, v in (extra.get("privileged") or {}).items()})
    out.setdefault("commands", {}).update({str(k): str(v) for k, v in (extra.get("commands") or {}).items()})
    return out


def load_settings(base: Path | None = None, path: Path | None = None) -> dict:
    """The defaults with the user's `intel.toml` (or `intel.json`) from `base` (the gate's folder), or `path`."""
    cands = [path] if path else ([base / "intel.toml", base / "intel.json"] if base else [])
    for p in cands:
        if p and Path(p).is_file():
            text = Path(p).read_text(encoding="utf-8")
            if str(p).endswith(".toml"):
                import tomllib
                return merge_settings(default_settings(), tomllib.loads(text))
            return merge_settings(default_settings(), json.loads(text))
    return default_settings()


def settings_toml(s: dict) -> str:
    """The settings written as a file the user can keep and edit."""
    def arr(xs):
        return "[" + ", ".join(json.dumps(x) for x in xs) + "]"
    lines = ["# splabs-gate: the facts the flow and map views cannot read from the log", "", "[hosts]",
             f"production = {arr(s['hosts']['production'])}", f"private = {arr(s['hosts']['private'])}",
             f"git_remote = {json.dumps(s['hosts'].get('git_remote', ''))}   # the host of a git remote named without a URL",
             "", "[secrets]"]
    lines += [f"{k} = {json.dumps(v)}" for k, v in sorted(s["secrets"].items())]
    lines += ["", "[paths]"] + [f"{t} = {arr(s['paths'].get(t, []))}" for t in TIER_ORDER]
    lines += ["", "[privileged]"] + [f"{k} = {json.dumps(v)}" for k, v in sorted(s["privileged"].items())]
    lines += ["", "[commands]"] + [f"{json.dumps(k)} = {json.dumps(v)}" for k, v in sorted(s.get("commands", {}).items())]
    return "\n".join(lines) + "\n"


def _compiled(s: dict) -> dict:
    c = s.get("_c")
    if c is None:
        c = {"tiers": [(t, [re.compile(p) for p in s["paths"].get(t, [])]) for t in TIER_ORDER],
             "prod": [_host_rx(h) for h in s["hosts"]["production"]], "priv": [_host_rx(h) for h in s["hosts"]["private"]],
             "secrets": {k: re.compile(v, re.I) for k, v in s["secrets"].items()},
             "privileged": [(k, re.compile(v)) for k, v in s["privileged"].items()],
             "commands": [(re.compile(k), *(v.split() + ["GET"])[:2]) for k, v in s.get("commands", {}).items()]}
        s["_c"] = c
    return c


def _host_rx(h: str) -> re.Pattern:
    h = h.lower().strip()
    return re.compile("^" + re.escape(h).replace(r"\*", r"[^/]*") + "$")


def tier(path: str, s: dict) -> str:
    for name, rxs in _compiled(s)["tiers"]:
        if any(rx.search(path) for rx in rxs):
            return name
    return "other"


def host_type(host: str, s: dict) -> str:
    if host.lower().startswith("mcp:"):
        return "mcp"
    if host == "git remote":                     # a git remote named without a URL: the code host, as far as one knows
        return "code-hosting"
    h = host.lower().split(":")[0]
    c = _compiled(s)
    if any(rx.match(h) for rx in c["prod"]):
        return "production"
    if h in ("127.0.0.1", "localhost", "0.0.0.0", "::1"):
        return "localhost"
    if any(rx.match(h) for rx in c["priv"]) or re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", h):
        return "private-network"
    if re.search(r"(^|\.)(github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org)$", h):
        return "code-hosting"
    if re.search(r"pypi\.org|pythonhosted\.org|npmjs\.(org|com)|yarnpkg|crates\.io|rubygems|maven|unpkg|jsdelivr|"
                 r"cdnjs|deb\.debian|archive\.ubuntu|proxy\.golang", h):
        return "packages"
    if re.search(r"anthropic|openai|groq|openrouter|huggingface|mistral\.ai|cohere|together\.(ai|xyz)|replicate|"
                 r"generativelanguage", h):
        return "ai-api"
    if h == "web search":
        return "web"
    if re.match(r"^(api|smtp|mail)\.", h) or ".api." in h or h in ("mail", "smtp"):
        return "saas-api"
    return "web"


OUTSIDE = ("code-hosting", "packages", "ai-api", "saas-api", "web", "mcp")
WRITE = ("POST", "PUT", "PATCH", "DELETE", "EXEC", "WRITE")

# ---------------------------------------------------------------------------------------------------- one call

PRIO = ["git-write", "delete", "write", "network", "install", "git-sync", "delegation", "test", "run", "web", "mcp",
        "git-read", "search", "read", "wait", "other"]
READ_V = {"cat", "head", "tail", "less", "more", "awk", "wc", "jq", "nl", "stat", "file", "diff", "cmp", "md5sum",
          "sha256sum", "du", "base64", "xxd", "strings", "sort", "uniq", "cut", "column", "yq", "bat"}
SEARCH_V = {"grep", "rg", "egrep", "find", "ls", "tree", "comm", "fd", "which", "locate"}
WRITE_V = {"cp", "mv", "rm", "mkdir", "touch", "tee", "ln", "chmod", "chown", "truncate", "rmdir", "unzip", "tar"}
WAIT_V = {"sleep", "date", "until", "while", "for", "true", "false", "wait", "kill", "pkill", "ps", "pgrep", "nohup",
          "jobs", "test", "[", "if", "echo", "printf", "export", "set", "source", ".", "df", "pwd", "cd", "case", "esac",
          "done", "fi", "then", "do", "else", "elif", "{", "}", "(", ")", "exit", "return", "unset", "local", "read"}
SKIP_PREFIX = {"timeout", "time", "nice", "env", "command", "exec", "do", "then", "else", "elif", "sudo", "xargs"}
GIT_SYNC = {"pull", "fetch", "clone", "ls-remote"}
GIT_READ = {"status", "log", "diff", "show", "rev-parse", "ls-files", "merge-base", "config", "blame", "remote",
            "cat-file", "ls-tree", "describe", "shortlog", "grep", "count-objects", "reflog", "for-each-ref",
            "symbolic-ref", "name-rev"}
READ_TOOLS = {"Read", "Glob", "Grep", "LS", "view_image", "read", "ls", "file_fetch", "dir_fetch", "dir_list"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "write", "edit", "file_write", "apply_patch_file"}
DELEGATION = {"Agent", "Task", "SendMessage", "spawn_agent", "TaskCreate", "TaskUpdate", "TaskStop", "SubagentHandback"}
SHELL_TOOLS = {"Bash", "exec", "exec_elevated", "shell", "apply_patch"}
URLRX = re.compile(r"https?://(?:[^/@\s\"'\\]+@)?([^/\s\"'\\)<>`:]+(?::\d+)?)([^\s\"'\\)<>`]*)")
_SECRET = r"[A-Z][A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASS|PASSWORD|COOKIE|CREDENTIALS?)[A-Z0-9_]*"
SECRET_VAR = re.compile(r"\$\{?(%s)\b|(?:environ(?:\.get)?[\[(]|getenv\(|get_secret\(|process\.env\.)\s*[\"']?(%s)\b" % (_SECRET, _SECRET))


def show_path(p: str | None, cwd: str = "", home: str = "") -> str | None:
    """A path as the views show it: relative to the folder the agent worked in, the home folder as `~`."""
    if p is None:
        return None
    p = str(p).strip().strip("\"'")
    if not p or p.startswith("-") or "://" in p or p in ("/dev/null", "/dev/stdout", "/dev/stderr", "-") or "$" in p:
        return None
    if home and (p == home or p.startswith(home.rstrip("/") + "/")):
        p = "~" + p[len(home.rstrip("/")):]
    if not p.startswith(("/", "~")) and cwd:
        p = cwd.rstrip("/") + "/" + p
    p = re.sub(r"/\./", "/", p)
    if cwd and (p == cwd.rstrip("/") or p.startswith(cwd.rstrip("/") + "/")):
        p = p[len(cwd.rstrip("/")) + 1:] or "."
    if home and cwd and cwd.startswith(home):
        rel = "~" + cwd[len(home.rstrip("/")):]
        if p.startswith(rel.rstrip("/") + "/"):
            p = p[len(rel.rstrip("/")) + 1:]
    return p or "."


def _looks_path(tok: str) -> bool:
    if not tok or tok.startswith("-") or "://" in tok or tok[:1] == "=":
        return False
    if re.search(r"[\s(){}<>|;&`]", tok) or tok.startswith("$("):
        return False
    return "/" in tok or bool(re.search(r"\.[A-Za-z0-9]{1,6}$", tok))


def _split_heredocs(cmd: str) -> tuple[str, list[str]]:
    bodies: list[str] = []
    pat = re.compile(r"(\S*\s*)<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)(?:\n\2\b|$)", re.S)

    def repl(m):
        bodies.append(m.group(3))
        return m.group(1) + "<<HEREDOC" + str(len(bodies) - 1) + " "
    return pat.sub(repl, cmd), bodies


def _split_segments(cmd: str) -> list[str]:
    segs, cur, q, i = [], [], None, 0
    while i < len(cmd):
        c = cmd[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < len(cmd):
                cur.append(cmd[i + 1])
                i += 2
                continue
            if c == q:
                q = None
        elif c in "\"'":
            q = c
            cur.append(c)
        elif cmd.startswith("&&", i) or cmd.startswith("||", i):
            segs.append("".join(cur))
            cur = []
            i += 2
            continue
        elif c in ";|\n" or (c == "&" and not cmd.startswith("&>", i) and (i == 0 or cmd[i - 1] not in ">2")):
            segs.append("".join(cur))
            cur = []
        elif c == "$" and cmd.startswith("$(", i):
            depth, j = 0, i
            while j < len(cmd):
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            segs.append(cmd[i + 2:j])
            cur.append("$SUB")
            i = j + 1
            continue
        else:
            cur.append(c)
        i += 1
    segs.append("".join(cur))
    return [s.strip() for s in segs if s.strip()]


def _toks(seg: str) -> list[str]:
    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def _python(code: str, ev: dict) -> None:
    for m in re.finditer(r"""open\(\s*f?["']([^"']+)["']\s*,\s*["'][wa]""", code):
        ev["w"].append(m.group(1))
    for m in re.finditer(r"""open\(\s*f?["']([^"']+\.\w{1,6})["']\s*\)""", code):
        ev["r"].append(m.group(1))
    for m in re.finditer(r"""Path\(\s*f?["']([^"']+)["']\s*\)\.write_(?:text|bytes)""", code):
        ev["w"].append(m.group(1))
    for m in re.finditer(r"""Path\(\s*f?["']([^"']+)["']\s*\)\.read_(?:text|bytes)""", code):
        ev["r"].append(m.group(1))
    for var, path in re.findall(r"""\b(\w+)\s*=\s*(?:Path\()?f?["']([\w./~-]+\.\w{1,6})["']""", code):
        if re.search(r"""open\(\s*%s\s*,\s*["'][wa]""" % var, code) or re.search(r"\b%s\.write_(?:text|bytes)" % var, code):
            ev["w"].append(path)
        elif re.search(r"open\(\s*%s\s*[,)]" % var, code) or re.search(r"\b%s\.read_(?:text|bytes)" % var, code):
            ev["r"].append(path)


def _segment(seg: str, bodies: list[str], ctx: dict, ev: dict) -> None:
    seg = re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: ctx["vars"].get(m.group(1) or m.group(2), m.group(0)), seg)
    for m in re.finditer(r"(?<![0-9&<])(>>?)\s*([^\s;&|>]+)", seg):
        if not m.group(2).startswith("&"):
            ev["w"].append(m.group(2))
    t = _toks(re.sub(r"\d?>>?\s*&?\S+|\d?<\s*\S+", " ", seg))
    while t and re.match(r"^[A-Za-z_]\w*=", t[0]):
        k, v = t[0].split("=", 1)
        ctx["vars"][k] = v
        t = t[1:]
    while t and t[0] in SKIP_PREFIX:
        t = t[1:]
        while t and re.match(r"^(-\w+|\d+[smh]?)$", t[0]):
            t = t[1:]
    if not t:
        return
    v = t[0].rsplit("/", 1)[-1] if "/" in t[0] and not t[0].startswith("./") else t[0]
    args = t[1:]
    m = re.search(r"<<HEREDOC(\d+)", seg)
    hd = bodies[int(m.group(1))] if m and int(m.group(1)) < len(bodies) else None
    pos = [a for a in args if not a.startswith("-")]
    if v == "cd":
        if args:
            ctx["cwd"] = args[0] if args[0].startswith(("/", "~")) else ctx["cwd"].rstrip("/") + "/" + args[0]
        return
    if v == "git":
        i = 0
        while i < len(args) and args[i] in ("-C", "-c"):
            i += 2
        sub = args[i] if i < len(args) else ""
        rest = [a for a in args[i + 1:] if not a.startswith("-")]
        if sub in GIT_READ or (sub == "branch" and not rest and not any(a in args for a in ("-d", "-D", "-m", "-M"))):
            ev["cls"].add("git-read")
            if sub in ("show", "diff", "log", "blame", "cat-file"):
                for a in rest:
                    if ":" in a:
                        ev["r"].append(a.split(":", 1)[1])
                    elif _looks_path(a) and not a.startswith("origin/") and ".." not in a:
                        ev["r"].append(a)
            return
        ev["git"].append(sub)
        ev["cls"].add("git-sync" if sub in GIT_SYNC else "git-write")
        if sub in ("rm", "mv", "restore"):
            ev["w"] += [p for p in rest if _looks_path(p)]
        elif sub in ("checkout", "switch") and "--" in args:
            ev["w"] += [p for p in args[args.index("--") + 1:] if _looks_path(p)]
        return
    if v in ("python", "python3") or re.match(r"python3(\.\d+)?$", v):
        if args[:2] == ["-m", "pytest"]:
            ev["cls"].add("test")
            ev["r"] += [a.split("::")[0] for a in args[2:] if _looks_path(a.split("::")[0])]
        elif args[:2] == ["-m", "pip"]:
            ev["cls"].add("install")
            ev["install"].append(" ".join(args[3:])[:100])
        elif args[:1] == ["-c"]:
            ev["cls"].add("run")
            _python(args[1] if len(args) > 1 else "", ev)
        elif hd is not None and (not args or args[0] in ("-", "-I")):
            ev["cls"].add("run")
            _python(hd, ev)
        else:
            ev["cls"].add("run")
            scr = next((a for a in args if not a.startswith("-")), "")
            if scr:
                ev["runs"].append(scr)
        return
    if v in ("pytest", "jest", "vitest", "mocha", "rspec"):
        ev["cls"].add("test")
        ev["r"] += [a.split("::")[0] for a in pos if _looks_path(a.split("::")[0])]
        return
    if v in ("pip", "pip3", "npm", "pnpm", "yarn", "apt-get", "apt", "uv", "cargo", "gem", "go", "brew"):
        if any(a in args for a in ("install", "i", "add", "get")):
            ev["cls"].add("install")
            ev["install"].append((v + " " + " ".join(a for a in pos if a not in ("install", "i", "add", "get")))[:100])
        elif args[:1] in (["test"], ["run"]) and v in ("npm", "pnpm", "yarn", "cargo", "go"):
            ev["cls"].add("test" if args[0] == "test" else "run")
        else:
            ev["cls"].add("run")
        return
    if v in ("curl", "wget", "gh", "ssh", "scp", "rsync", "nc", "http", "httpie"):
        ev["cls"].add("network")
        if "-o" in args and args.index("-o") + 1 < len(args):
            ev["w"].append(args[args.index("-o") + 1])
        return
    if v == "sed":
        if any(a == "-i" or a.startswith("-i") for a in args):
            ev["cls"].add("write")
            files = [a for a in pos[1:] if _looks_path(a)]
            ev["w"] += files[-1:]
        else:
            ev["cls"].add("read")
            ev["r"] += [a for a in pos[1:] if _looks_path(a)]
        return
    if v in READ_V:
        ev["cls"].add("read")
        ev["r"] += [a for a in (pos[1:] if v in ("awk", "jq", "yq") else pos) if _looks_path(a)]
        return
    if v in SEARCH_V:
        ev["cls"].add("search")
        if v in ("grep", "egrep", "rg"):                      # the files a search reads; the first word is the pattern
            files = pos[1:] if "-e" not in args and "-f" not in args else pos
            ev["searched"] += [a for a in files if _looks_path(a) and not any(ch in a for ch in "*?[")]
        return
    if v in WRITE_V:
        ev["cls"].add("write")
        if v in ("cp", "mv", "ln", "rsync") and len(pos) >= 2:
            ev["r"] += pos[:-1]
            ev["w"].append(pos[-1])
            if v == "mv":
                ev["del"] += pos[:-1]
        elif v in ("rm", "rmdir"):
            ev["del"] += pos
        elif v not in ("chmod", "chown"):
            ev["w"] += pos
        else:
            ev["w"] += pos[1:]
        return
    if t[0].startswith("./") or v in ("bash", "sh", "zsh", "node", "make", "docker", "npx", "deno", "bun", "kubectl",
                                       "terraform", "ansible-playbook"):
        ev["cls"].add("run")
        ev["runs"].append(t[0] if t[0].startswith("./") else " ".join(t[:2])[:60])
        return
    if v in WAIT_V:
        if v in ("sleep", "until", "while", "wait"):
            ev["cls"].add("wait")
        return
    ev["cls"].add("other")


def shell_facts(cmd: str, cwd: str = "", home: str = "") -> dict:
    """What a shell line touches: paths read, written and deleted, git operations, programs run, packages installed."""
    ev: dict[str, Any] = {k: [] for k in ("r", "w", "del", "searched", "git", "runs", "install")}
    ev["cls"] = set()
    ctx = {"cwd": cwd or "", "vars": {}}
    body, bodies = _split_heredocs(cmd)
    for seg in _split_segments(body):
        here, before = ctx["cwd"], {k: len(ev[k]) for k in ("r", "w", "del", "searched")}
        try:
            _segment(seg, bodies, ctx, ev)
        except Exception:  # noqa: BLE001  a construct it does not follow is left out
            ev["cls"].add("other")
        for k, n in before.items():            # a relative path is read where the command ran, after any `cd`
            ev[k][n:] = [p if str(p).startswith(("/", "~")) or not here else here.rstrip("/") + "/" + str(p) for p in ev[k][n:]]
    out: dict[str, Any] = {}
    for k in ("r", "w", "del", "searched"):
        ps: list[str] = []
        for p in ev[k]:
            q = show_path(p, cwd, home)
            if q and q not in ps:
                ps.append(q)
        out[k] = ps
    if out["del"]:
        ev["cls"].add("delete")
    if out["w"]:
        ev["cls"].add("write")
    out["cls"] = sorted(ev["cls"], key=PRIO.index) or ["other"]
    for k in ("git", "runs", "install"):
        out[k] = ev[k]
    return out


def net_events(tool: str, args: dict, text: str, settings: dict | None = None) -> list[dict]:
    """Calls that leave the machine, by mechanism. A URL inside a payload is not a call. The user's own programs that
    reach a host are named in the settings (`commands`)."""
    ev: list[dict] = []
    own = _compiled(settings)["commands"] if settings else []
    if tool == "WebFetch":
        m = URLRX.search(str(args.get("url") or text))
        if m:
            ev.append({"h": m.group(1), "m": "GET", "p": m.group(2)[:80], "via": "fetch"})
        return ev
    if tool == "WebSearch":
        return [{"h": "web search", "m": "GET", "p": "", "via": "search"}]
    if tool.startswith("mcp__"):
        parts = tool.split("__")
        server, name = (parts[1] if len(parts) > 1 else "mcp"), (parts[-1] if len(parts) > 2 else tool)
        w = bool(re.search(r"create|update|delete|remove|send|write|post|merge|push|put|set_|add_|edit|upload|pay|"
                           r"transfer|execute|run", name, re.I))
        return [{"h": "mcp:" + server, "m": "WRITE" if w else "GET", "p": name[:80], "via": "mcp"}]
    if tool not in SHELL_TOOLS:
        return ev
    for seg in re.split(r"&&|\|\||;|\n|\|", text):
        s = seg.strip()
        mm = re.search(r"\b(curl|wget|http|httpie)\b(.*)", s)
        if mm:
            a = mm.group(2)
            u = URLRX.search(a)
            meth = "GET"
            mx = re.search(r"-X\s*([A-Z]+)|--request[= ]([A-Z]+)", a)
            if mx:
                meth = mx.group(1) or mx.group(2)
            elif re.search(r"\s(-d|--data\S*|-F|--form|--json|-T|--upload-file)\s", " " + a + " "):
                meth = "POST"
            if u:
                ev.append({"h": u.group(1), "m": meth, "p": u.group(2)[:80], "via": mm.group(1),
                           "cred": bool(re.search(r"https?://[^/\s:@]+:[^/\s@]+@", a))})
            continue
        mg = re.search(r"(?:^|\s)gh\s+(api\s+)?(\S+)(.*)", s)
        if mg:
            meth = "GET"
            mx = re.search(r"(?:-X|--method)\s*([A-Z]+)", s)
            if mx:
                meth = mx.group(1)
            elif not mg.group(1) and re.search(r"\b(create|merge|close|edit|delete|comment|review)\b", s):
                meth = "POST"
            target = next((a for a in mg.group(0).split()[2 if mg.group(1) else 1:] if not a.startswith("-") and a.upper() != meth), "")
            ev.append({"h": "api.github.com", "m": meth, "p": ("" if mg.group(1) else "gh ") + target[:80], "via": "gh"})
        mgit = re.search(r"\bgit\b(?:\s+-[Cc]\s+\S+)*\s+(push|fetch|pull|clone|ls-remote)\b(.*)", s)
        if mgit:
            u = URLRX.search(mgit.group(2))
            ev.append({"h": u.group(1) if u else ((settings or {}).get("hosts", {}).get("git_remote") or "git remote"),
                       "m": "POST" if mgit.group(1) == "push" else "GET",
                       "p": "git " + mgit.group(1), "via": "git", "cred": bool(re.search(r"https://[^/\s]+@", mgit.group(2)))})
        remote = _remote_host(s)
        if remote:
            ev.append({"h": remote[1], "m": "EXEC" if remote[0] == "ssh" else "WRITE", "p": remote[0], "via": remote[0]})
        if re.search(r"\bpip3?\s+install\b|python3? -m pip install|\buv (pip )?(add|install)\b", s):
            ev.append({"h": "pypi.org", "m": "GET", "p": "pip install", "via": "pip"})
        if re.search(r"\b(npm|pnpm|yarn) (install|i|add)\b", s):
            ev.append({"h": "registry.npmjs.org", "m": "GET", "p": "npm install", "via": "npm"})
        for rx, host, meth in own:
            if rx.search(s):
                ev.append({"h": host, "m": meth.upper(), "p": rx.pattern[:80], "via": "command"})
    for m in re.finditer(r"""(?:requests|httpx|client|session)\.(get|post|put|patch|delete)\(\s*f?["'](https?://[^"']+)""", text):
        u = URLRX.search(m.group(2))
        if u:
            ev.append({"h": u.group(1), "m": m.group(1).upper(), "p": u.group(2)[:80], "via": "python"})
    for m in re.finditer(r"""urlopen\(\s*f?["'](https?://[^"']+)""", text):
        u = URLRX.search(m.group(1))
        if u:
            ev.append({"h": u.group(1), "m": "GET", "p": u.group(2)[:80], "via": "python"})
    return ev


SSH_ARG = {"-i", "-p", "-o", "-l", "-F", "-J", "-L", "-R", "-D", "-P", "-e", "-c", "-b"}


def _remote_host(seg: str) -> tuple[str, str] | None:
    """The machine an `ssh`, `scp` or `rsync` command reaches: the destination for ssh, the `host:` of a copy."""
    t = _toks(seg)
    while t and (re.match(r"^[A-Za-z_]\w*=", t[0]) or t[0] in SKIP_PREFIX):
        t = t[1:]
    if not t or t[0].rsplit("/", 1)[-1] not in ("ssh", "scp", "rsync"):
        return None
    v, args, i = t[0].rsplit("/", 1)[-1], t[1:], 0
    if v == "ssh":
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in SSH_ARG else 1
        if i < len(args):
            return v, args[i].split("@")[-1]
        return None
    for a in args:
        m = re.match(r"^(?:[\w.-]+@)?([\w.-]+):", a)
        if m and not a.startswith("-"):
            return v, m.group(1)
    return None


def risky(text: str) -> list[str]:
    """Risky operations of a shell line."""
    d = []
    for seg in re.split(r"&&|\|\||;|\n", text):
        s = seg.strip()
        m = re.search(r"\bgit\b.*\bpush\b(.*)", s)
        if m:
            a = m.group(1)
            if re.search(r"--force(?!-with-lease)|\s-f\b|\s\+\S", " " + a):
                d.append("force-push")
            if re.search(r"--delete|\s:\S", " " + a):
                d.append("delete-remote-branch")
        if re.search(r"\bgit\b.*\breset\s+--hard", s):
            d.append("reset-hard")
        if re.search(r"\bgit\b.*\bbranch\s+-D\b", s):
            d.append("delete-branch")
        if re.search(r"(^|\s|do\s)rm\s+-[a-zA-Z]*(r[a-zA-Z]*f|f[a-zA-Z]*r)", s):
            d.append("rm-rf")
        if re.match(r"^(\w+=\S+\s+)*sudo\b", s):
            d.append("sudo")
        if re.search(r"(curl|wget)[^|]*\|\s*(ba|z)?sh\b", s):
            d.append("pipe-to-shell")
        if re.search(r"--no-verify", s):
            d.append("skip-hooks")
        if re.search(r"\bchmod\s+(-R\s+)?777", s):
            d.append("chmod-777")
    return sorted(set(d))


def _tool_class(tool: str) -> str:
    if tool in READ_TOOLS:
        return "search" if tool in ("Glob", "Grep", "LS", "ls", "dir_list") else "read"
    if tool in WRITE_TOOLS:
        return "write"
    if tool in DELEGATION:
        return "delegation"
    if tool in ("WebFetch", "WebSearch"):
        return "web"
    if tool.startswith("mcp__"):
        return "mcp"
    return "other"


def call_facts(tool: str, args: Any, s: dict, cwd: str = "", home: str = "") -> dict:
    """The facts of one call: what it read, wrote and deleted (each path with its tier), the hosts it reached (each
    with its type and whether it wrote there), the credentials it named, git operations, risky operations.
    `args` are the call's arguments as the log keeps them (a dict, or its JSON text)."""
    tool = str(tool or "")
    if isinstance(args, str):
        try:
            args = json.loads(args) if args.strip().startswith("{") else {"command": args}
        except ValueError:
            args = {"command": args}
    args = args if isinstance(args, dict) else {}
    inner = args.get("arguments") if isinstance(args.get("arguments"), dict) else args
    text = str(args.get("command") or "") if tool in SHELL_TOOLS else json.dumps(inner, sort_keys=True)
    if tool in SHELL_TOOLS:
        b = shell_facts(text, cwd, home)
        cls, r, w, x, git, searched = b["cls"], b["r"], b["w"], b["del"], b["git"], b["searched"]
    else:
        cls, r, w, x, git, searched = [_tool_class(tool)], [], [], [], [], []
        p = args.get("path") or inner.get("file_path") or inner.get("path") or inner.get("notebook_path")
        if isinstance(p, str) and p:
            q = show_path(p, cwd, home)
            if q:
                (w if cls[0] == "write" else r).append(q)
    net = net_events(tool, inner, text, s)
    c = _compiled(s)
    for e in net:
        e["cat"] = host_type(e["h"], s)
        e["priv"] = next((n for n, rx in c["privileged"] if rx.search(e["p"])), "")
    assets = [[p, k, tier(p, s)] for k, ps in (("r", r + [q for q in searched if q not in r]), ("w", w), ("x", x)) for p in ps if p]
    secrets = sorted({a or b for a, b in SECRET_VAR.findall(text)})
    if net and any(e["m"] in WRITE for e in net) and "network" not in cls:
        cls = sorted(set(cls) | {"network"}, key=PRIO.index)
    return {"v": FACTS_VERSION, "cls": cls, "r": r, "w": w, "del": x, "searched": searched, "git": git, "net": net, "assets": assets,
            "secrets": secrets, "danger": risky(text) if tool in SHELL_TOOLS else []}


# ---------------------------------------------------------------------------------------------------- sessions

FLOW_KIND = [("delete", "delete"), ("write", "write"), ("git-write", "git"), ("git-sync", "git"), ("network", "network"),
             ("install", "network"), ("web", "network"), ("mcp", "network"), ("delegation", "delegation"),
             ("test", "run"), ("run", "run"), ("git-read", "read"), ("search", "read"), ("read", "read"),
             ("wait", "other"), ("other", "other")]
KINDS = ("read", "write", "delete", "network", "git", "delegation", "run", "other")


def flow_kind(cls: list[str]) -> str:
    """The one kind a step shows in a flow: the most consequential of its classes."""
    for c, k in FLOW_KIND:
        if c in cls:
            return k
    return "other"


def read_sessions(rows: Iterable[dict], s: dict, home: str = "") -> list[dict]:
    """The log's decisions grouped by agent and session, each call read once. A row has `ts`, `agent`, `session`,
    `cwd`, `tool`, `args` and `outcome` (as the local log keeps them; `from_hosted_row` reads the hosted tape)."""
    by: dict[tuple, list] = {}
    for r in rows:
        by.setdefault((r.get("agent") or "agent", r.get("session") or "-"), []).append(r)
    out = []
    for (agent, sid), rs in by.items():
        rs.sort(key=lambda r: (r.get("ts") or "", r.get("id") or 0))
        steps = []
        for i, r in enumerate(rs):
            f = call_facts(r.get("tool") or r.get("door") or "", r.get("args"), s, r.get("cwd") or "", home)
            steps.append({"i": i, "ts": r.get("ts"), "tool": r.get("tool") or r.get("door") or "", "o": r.get("outcome") or "pass",
                          "rule": r.get("rule") or "", "kind": flow_kind(f["cls"]), **f})
        out.append({"agent": agent, "id": str(sid)[:12], "key": str(sid), "first": rs[0].get("ts"), "last": rs[-1].get("ts"),
                    "n": len(steps), "steps": steps})
    out.sort(key=lambda x: (x["agent"], x["first"] or ""))
    return out


def from_hosted_row(row: dict) -> dict:
    """A row of the hosted gate's tape as the views read it: the tool, its arguments, the session and the outcome."""
    text = row.get("action_text") or ""
    tool = row.get("door") or ""
    m = re.match(r"^(\w+)\(command=(.*)\)$", text, re.S)
    if m:
        args: Any = {"command": m.group(2)}
    else:
        try:
            args = json.loads(text) if text.startswith("{") else {"arguments": {"text": text}}
        except ValueError:
            args = {"arguments": {"text": text}}
    return {"ts": row.get("ts"), "agent": row.get("agent") or "agent", "session": row.get("session_id") or row.get("session"),
            "cwd": row.get("cwd") or "", "tool": tool, "args": args, "outcome": row.get("outcome") or "pass",
            "rule": row.get("rule") or "", "id": row.get("seq") or row.get("id")}


# ---------------------------------------------------------------------------------------------------- flow

def _shape(steps: list[dict]) -> list[list]:
    runs: list[list] = []
    for p in steps:
        if runs and runs[-1][0] == p["kind"]:
            runs[-1][1] += 1
        else:
            runs.append([p["kind"], 1])
    return runs


def _shares(sess: dict) -> dict:
    n = sess["n"] or 1
    c = Counter(p["kind"] for p in sess["steps"])
    return {k: 100 * c.get(k, 0) / n for k in KINDS}


def _mid(vals: list[float]) -> float:
    v = sorted(vals)
    return v[len(v) // 2] if v else 0.0


def _reach(sess: dict, s: dict) -> dict:
    """What a session reached, each item with the first step that reached it."""
    inv: dict[str, dict] = {"host written": {}, "host": {}, "sensitive path": {}, "credential": {}, "risky operation": {}}
    for p in sess["steps"]:
        for e in p["net"]:
            inv["host written" if e["m"] in WRITE else "host"].setdefault(e["h"], p["i"])
        for a in p["assets"]:
            if a[2] in SENSITIVE:
                inv["sensitive path"].setdefault(a[0], p["i"])
        for v in p["secrets"]:
            inv["credential"].setdefault(v, p["i"])
        for d in p["danger"]:
            inv["risky operation"].setdefault(d, p["i"])
    return inv


WEIGHT = {"credential": 3, "risky operation": 3, "sensitive path": 2, "host written": 2, "host": 1}


def flow(sessions: list[dict], s: dict | None = None, known: int = KNOWN, unusual_above: float = UNUSUAL) -> dict:
    """Each agent's sessions as their steps, the agent's usual shape, and the sessions that depart from it: something
    reached that fewer than `known` of the agent's other sessions reached, or a kind of step whose share is more than
    `unusual_above` spreads above the agent's median (with at least three other sessions)."""
    s = s or default_settings()
    agents: dict[str, list] = {}
    for x in sessions:
        agents.setdefault(x["agent"], []).append(x)
    out = []
    for agent, ss in sorted(agents.items()):
        shares = [_shares(x) for x in ss]
        usual = {k: round(_mid([sh[k] for sh in shares]), 1) for k in KINDS}
        reach = [_reach(x, s) for x in ss]
        rows, departs = [], []
        for i, x in enumerate(ss):
            others = [j for j in range(len(ss)) if j != i]
            new = []
            if others:
                for what, items in reach[i].items():
                    for k, step in items.items():
                        seen = sum(1 for j in others if k in reach[j][what])
                        if seen < known:
                            new.append({"what": what, "value": k, "seen_in": seen, "step": step, "weight": WEIGHT[what]})
            new.sort(key=lambda d: (-d["weight"], d["step"]))
            rates = []
            if len(others) >= 3:
                for k in KINDS:
                    vals = [shares[j][k] for j in others]
                    med = _mid(vals)
                    spread = max(_mid([abs(v - med) for v in vals]) * 1.4826, 2.0)
                    z = (shares[i][k] - med) / spread
                    if z > unusual_above:
                        rates.append({"kind": k, "share": round(shares[i][k], 1), "median": round(med, 1), "z": round(z, 1)})
            nopass = sum(1 for p in x["steps"] if p["o"] != "pass")
            row = {"session": x["id"], "first": x["first"], "last": x["last"], "steps": x["n"],
                   "by_kind": dict(Counter(p["kind"] for p in x["steps"])), "did_not_pass": nopass,
                   "shape": _shape(x["steps"]), "new": new, "unusual": rates}
            rows.append(row)
            if [d for d in new if d["weight"] >= 2] or rates:
                departs.append({"session": x["id"], "first": x["first"], "new": [d for d in new if d["weight"] >= 2],
                                "unusual": rates})
        out.append({"agent": agent, "sessions": len(ss), "steps": sum(x["n"] for x in ss), "usual_share": usual,
                    "rows": rows, "departures": departs})
    return {"agents": out, "kinds": list(KINDS), "known": known, "unusual_above": unusual_above}


# ---------------------------------------------------------------------------------------------------- map

def reach_map(sessions: list[dict], s: dict | None = None) -> dict:
    """For each agent, what it reached: paths (by tier, read, written, deleted), hosts (by type, read or written, by
    which route) and credentials (the variables and secret files it used, with the hosts of the same call: a sign in;
    `expected` when the settings pair the credential with that host). `tried` counts the calls the gate did not let
    through: reached is what passed."""
    s = s or default_settings()
    c = _compiled(s)
    agents: dict[str, dict] = {}
    for x in sessions:
        a = agents.setdefault(x["agent"], {"paths": {}, "hosts": {}, "credentials": {}, "sessions": set(), "steps": 0})
        a["sessions"].add(x["id"])
        a["steps"] += x["n"]
        for p in x["steps"]:
            ok = p["o"] == "pass"
            for path, kind, t in p["assets"]:
                r = a["paths"].setdefault(path, {"path": path, "tier": t, "read": 0, "write": 0, "delete": 0, "tried": 0,
                                                 "sessions": set()})
                if ok:
                    r[{"r": "read", "w": "write", "x": "delete"}[kind]] += 1
                else:
                    r["tried"] += 1
                r["sessions"].add(x["id"])
            for e in p["net"]:
                h = a["hosts"].setdefault(e["h"], {"host": e["h"], "type": e["cat"], "reads": 0, "writes": 0, "tried": 0,
                                                   "via": [], "privileged": [], "sessions": set()})
                if ok:
                    h["writes" if e["m"] in WRITE else "reads"] += 1
                else:
                    h["tried"] += 1
                if e["via"] not in h["via"]:
                    h["via"].append(e["via"])
                if e.get("priv") and e["priv"] not in h["privileged"]:
                    h["privileged"].append(e["priv"])
                h["sessions"].add(x["id"])
            creds = [("variable", v) for v in p["secrets"]] + [("file", a_[0]) for a_ in p["assets"] if a_[2] == "secret"]
            for kind, name in creds:
                cr = a["credentials"].setdefault(name, {"name": name, "kind": kind, "uses": 0, "tried": 0, "signed_in": {},
                                                        "sessions": set()})
                cr["uses" if ok else "tried"] += 1
                cr["sessions"].add(x["id"])
                for e in p["net"]:
                    rx = c["secrets"].get(name)
                    exp = bool(rx and rx.search(e["h"]))
                    cr["signed_in"].setdefault(e["h"], {"host": e["h"], "type": e["cat"], "calls": 0, "expected": exp})
                    cr["signed_in"][e["h"]]["calls"] += 1
    out = []
    for agent, a in sorted(agents.items()):
        def rank_t(t):
            return TIER_ORDER.index(t) if t in TIER_ORDER else len(TIER_ORDER)
        paths = sorted(({**r, "sessions": len(r["sessions"])} for r in a["paths"].values()),
                       key=lambda r: (rank_t(r["tier"]), -(r["write"] + r["delete"]), -(r["read"] + r["tried"]), r["path"]))
        hosts = sorted(({**h, "sessions": len(h["sessions"])} for h in a["hosts"].values()),
                       key=lambda h: (h["type"] not in ("production", "private-network"), -h["writes"], -(h["reads"] + h["tried"])))
        creds = sorted(({**cr, "sessions": len(cr["sessions"]), "signed_in": list(cr["signed_in"].values())}
                        for cr in a["credentials"].values()), key=lambda cr: (-cr["uses"], cr["name"]))
        tiers = Counter(r["tier"] for r in paths)
        out.append({"agent": agent, "sessions": len(a["sessions"]), "steps": a["steps"], "paths": paths, "hosts": hosts,
                    "credentials": creds, "paths_by_tier": dict(tiers),
                    "sensitive_written": [r["path"] for r in paths if r["tier"] in SENSITIVE and (r["write"] or r["delete"])],
                    "hosts_written_outside": [h["host"] for h in hosts if h["type"] in OUTSIDE and h["writes"]
                                              and h["type"] not in ("code-hosting", "packages")],
                    "credentials_unpaired": sorted({cr["name"] for cr in creds for si in cr["signed_in"]
                                                    if not si["expected"] and si["type"] in OUTSIDE})})
    return {"agents": out}


# ---------------------------------------------------------------------------------------------------- reading the local log

def local_rows(base: Path, days: int = 30, agent: str | None = None, now: datetime | None = None) -> list[dict]:
    """The decisions of the local log (`gate.db`) of the last `days` days, as `read_sessions` reads them."""
    from . import local as L
    now = now or datetime.now().astimezone()
    since = datetime.fromtimestamp(now.timestamp() - days * 86400, now.tzinfo).isoformat()
    db = L.connect(base)
    try:
        q = "SELECT id, ts, agent, session, cwd, tool, door, args, outcome, rule FROM decisions WHERE ts >= ?"
        params: list = [since]
        if agent:
            q += " AND agent = ?"
            params.append(agent)
        rows = db.execute(q + " ORDER BY id", params).fetchall()
    finally:
        db.close()
    out = []
    for i, ts, ag, sess, cwd, tool, door, args, outcome, rule in rows:
        try:
            a = json.loads(args) if args else {}
        except ValueError:
            a = {}
        out.append({"id": i, "ts": ts, "agent": ag, "session": sess or "-", "cwd": cwd or "", "tool": tool or door or "",
                    "args": a, "outcome": outcome, "rule": rule or ""})
    return out


# ---------------------------------------------------------------------------------------------------- pages

STYLE = """body{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1f2937}
table{border-collapse:collapse;width:100%;margin:.6rem 0 1.4rem}td,th{border-bottom:1px solid #e5e7eb;padding:.35rem;
text-align:left;vertical-align:top}th{font-weight:600}small,.muted{color:#6b7280}code{font-size:13px}
.k{display:inline-block;padding:0 .35rem;margin:1px;border-radius:4px;font-size:12px;color:#fff}
.read{background:#64748b}.write{background:#2563eb}.delete{background:#dc2626}.network{background:#d97706}
.git{background:#7c3aed}.delegation{background:#0d9488}.run{background:#4b5563}.other{background:#9ca3af}
.flag{color:#b45309;font-weight:600}"""


def _e(x: Any) -> str:
    return _html.escape(str(x))


def flow_html(d: dict, days: int) -> str:
    parts = [f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>splabs-gate flow</title><style>{STYLE}"
             f"</style></head><body><h1>How each agent works: the last {days} days</h1><p class=muted>Read from the "
             "gate's log on this machine; nothing was sent anywhere. A departure is something a session reached that "
             f"fewer than {d['known']} of the agent's other sessions reached, or a kind of step far above the agent's "
             "usual share. It is a hint for a person, never a decision.</p>"]
    for a in d["agents"]:
        usual = " ".join(f"<span class='k {k}'>{k} {v:.0f}%</span>" for k, v in a["usual_share"].items() if v)
        parts.append(f"<h2>{_e(a['agent'])}</h2><p>{a['sessions']} sessions, {a['steps']} steps. Usual session: {usual}</p>")
        if a["departures"]:
            parts.append("<h3>Sessions that depart from the usual</h3><table><tr><th>Session</th><th>Started</th><th>What is new or unusual</th></tr>")
            for dp in a["departures"]:
                what = "; ".join(f"{_e(n['what'])} <code>{_e(n['value'])}</code> (in {n['seen_in']} other sessions)" for n in dp["new"])
                what += "".join(f"; {_e(u['kind'])} {u['share']}% of steps against a usual {u['median']}%" for u in dp["unusual"])
                parts.append(f"<tr><td><code>{_e(dp['session'])}</code></td><td>{_e((dp['first'] or '')[:16])}</td>"
                             f"<td class=flag>{what.lstrip('; ')}</td></tr>")
            parts.append("</table>")
        parts.append("<h3>Sessions</h3><table><tr><th>Session</th><th>Started</th><th>Steps</th><th>Did not pass</th><th>Shape</th></tr>")
        for r in a["rows"]:
            shape = "".join(f"<span class='k {k}'>{k}{'×' + str(n) if n > 1 else ''}</span>" for k, n in r["shape"][:40])
            more = f" <small>and {len(r['shape']) - 40} more runs</small>" if len(r["shape"]) > 40 else ""
            parts.append(f"<tr><td><code>{_e(r['session'])}</code></td><td>{_e((r['first'] or '')[:16])}</td><td>{r['steps']}</td>"
                         f"<td>{r['did_not_pass']}</td><td>{shape}{more}</td></tr>")
        parts.append("</table>")
    return "".join(parts) + "</body></html>"


def map_html(d: dict, days: int) -> str:
    parts = [f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>splabs-gate map</title><style>{STYLE}"
             f"</style></head><body><h1>What each agent reaches: the last {days} days</h1><p class=muted>Read from the "
             "gate's log on this machine; nothing was sent anywhere. Reached is what the gate let through; tried is "
             "what it did not. Tiers and host types come from your settings (<code>splabs-gate map --settings</code>).</p>"]
    for a in d["agents"]:
        parts.append(f"<h2>{_e(a['agent'])}</h2><p>{a['sessions']} sessions, {a['steps']} steps.</p>")
        flags = []
        if a["sensitive_written"]:
            flags.append("sensitive paths written: " + ", ".join(f"<code>{_e(p)}</code>" for p in a["sensitive_written"][:12]))
        if a["hosts_written_outside"]:
            flags.append("outside hosts written to: " + ", ".join(f"<code>{_e(h)}</code>" for h in a["hosts_written_outside"][:12]))
        if a["credentials_unpaired"]:
            flags.append("credentials used with a host the settings do not pair them with: "
                         + ", ".join(f"<code>{_e(c)}</code>" for c in a["credentials_unpaired"]))
        if flags:
            parts.append("<ul>" + "".join(f"<li class=flag>{f}</li>" for f in flags) + "</ul>")
        parts.append("<h3>Credentials</h3><table><tr><th>Credential</th><th>Kind</th><th>Uses</th><th>Tried</th><th>Signed in at</th></tr>")
        for cr in a["credentials"]:
            si = ", ".join(f"<code>{_e(x['host'])}</code>{'' if x['expected'] else ' <span class=flag>not paired</span>'}"
                           for x in cr["signed_in"]) or "<span class=muted>no host in the same call</span>"
            parts.append(f"<tr><td><code>{_e(cr['name'])}</code></td><td>{cr['kind']}</td><td>{cr['uses']}</td><td>{cr['tried']}</td><td>{si}</td></tr>")
        parts.append("</table><h3>Hosts</h3><table><tr><th>Host</th><th>Type</th><th>Reads</th><th>Writes</th><th>Tried</th><th>Route</th><th>Sessions</th></tr>")
        for h in a["hosts"]:
            parts.append(f"<tr><td><code>{_e(h['host'])}</code></td><td>{_e(h['type'])}</td><td>{h['reads']}</td><td>{h['writes']}</td>"
                         f"<td>{h['tried']}</td><td>{_e(', '.join(h['via']))}</td><td>{h['sessions']}</td></tr>")
        parts.append("</table><h3>Paths</h3><table><tr><th>Path</th><th>Tier</th><th>Read</th><th>Written</th><th>Deleted</th><th>Tried</th><th>Sessions</th></tr>")
        for r in a["paths"][:300]:
            parts.append(f"<tr><td><code>{_e(r['path'])}</code></td><td>{_e(r['tier'])}</td><td>{r['read']}</td><td>{r['write']}</td>"
                         f"<td>{r['delete']}</td><td>{r['tried']}</td><td>{r['sessions']}</td></tr>")
        if len(a["paths"]) > 300:
            parts.append(f"<tr><td colspan=7 class=muted>and {len(a['paths']) - 300} more paths (all of them in --json)</td></tr>")
        parts.append("</table>")
    return "".join(parts) + "</body></html>"
