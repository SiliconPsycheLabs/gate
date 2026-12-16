"""`splabs-gate`: the gate on your own machine, in front of your coding agents: Claude Code, Codex, OpenClaw.

    splabs-gate init                 create ~/.splabs-gate (settings, local log, starter tables), wire the agents found
    splabs-gate status               what is wired, the mode, the counts, what each agent's gate cannot see
    splabs-gate log [-n 20]          the latest decisions
    splabs-gate test                 a harmless call the gate stops, to see it act
    splabs-gate mode MODE            shadow | enforce | decide (loosening asks you to confirm in your terminal)
    splabs-gate tools [add NAME]     tools seen that are not in the menu; add one (asks you to confirm)
    splabs-gate uninstall            remove the gate from every agent (asks you to confirm)
    splabs-gate proposals            rule changes proposed through /gate, waiting for you
    splabs-gate apply ID             read a proposal, its effect on your log, and apply it (asks you to confirm)
    splabs-gate reject ID            drop a proposal
    splabs-gate rules [list|show|add] ready-made rule packs, signed; `add` shows the change and asks you to confirm
    splabs-gate team [init|check]    the team's rules in the repository (.splabs-gate/team.json), which only tighten
    splabs-gate report [--days 7]    what passed, was stopped and was asked, per agent; also as a page (report.html)
    splabs-gate flow [--days 30]     how each agent works: each session as its steps, the usual shape, the departures
    splabs-gate map [--days 30]      what each agent reaches: paths, hosts and credentials, reached and tried
    splabs-gate share [on|off|preview|send]   send the log to your own hosted account: off unless you turn it on
    splabs-gate otel [on|off|preview|send]    send the decisions to an OpenTelemetry receiver: off unless you turn it on

Everything is decided on this machine (`splabs_gate.local`): no server, no key, no network. Nothing is sent anywhere.

Wiring, per agent:
- Claude Code: a PreToolUse hook in ~/.claude/settings.json.
- Codex: the same hook in ~/.codex/hooks.json (hooks are on by default; the person trusts it once in Codex's /hooks).
- OpenClaw: the gate plugin (splabs_gate/openclaw_plugin) installed by copy with `openclaw plugins install --force`, run on the
  person's terminal so they answer OpenClaw's consent question (without a terminal, the command is printed with
  `--accept-capabilities` and nothing changes), in local mode, and its entry in ~/.openclaw/openclaw.json.
Each settings file is backed up before it is changed, every other key and hook is kept, and running init again
changes nothing.

Changing the rules by talking to Claude (increment 3): init installs the `/gate` skill in ~/.claude/skills/gate and
registers the gate's local MCP server (`splabs_gate.local_mcp`) with Claude Code (`claude mcp add --scope user`) and
Codex (`[mcp_servers.splabs-gate]` in ~/.codex/config.toml). The agent proposes; `splabs-gate apply` in the person's
own terminal is the only way a proposal takes effect.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import local as L
from . import packs as K
from . import proposals as P
from . import otel as OT
from . import share as SH

AGENT_DIRS = {"claude-code": ".claude", "codex": ".codex", "openclaw": ".openclaw"}
AGENTS = AGENT_DIRS                     # the name of increment 1, kept for callers
NAMES = {"claude-code": "Claude Code", "codex": "Codex", "openclaw": "OpenClaw"}
PLUGIN_ID = "splabs-gate"
# Environment variables set in the shells that coding agents start: a command run by an agent never loosens the gate.
AGENT_ENV = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "CODEX_THREAD_ID",
             "OPENCLAW_SESSION", "OPENCLAW_SESSION_KEY", "CURSOR_AGENT")

# What each agent's hook sees and does not see, from the agents' own documentation (2026-12-02).
COVERAGE = {
    "claude-code": ["every tool call goes through the hook, MCP tools included (in the menu by name)",
                    "a person confirms an `ask` in Claude Code's own prompt"],
    "codex": ["the shell (`Bash`, `exec_command`), `apply_patch` (asked file by file), MCP tools and Codex's own tools",
              "NOT seen: hosted tools such as web search, and `write_stdin` polls of a command already approved",
              "Codex cannot ask a person from a hook: an `ask` rule reaches Codex as a refusal saying a person runs it",
              "the hook runs only once trusted in Codex's /hooks; a changed hook command must be trusted again"],
    "openclaw": ["every tool call goes through the plugin's before_tool_call; `exec` with `elevated` is closed",
                 "an `ask` becomes an OpenClaw approval request for the owner",
                 "`read`, `write`, `edit`, `ls` and the paired-machine file tools are read by their `path` field",
                 "OpenClaw's own setup tool (`openclaw`), `gateway` and `plugins` are closed; `secrets` only asks the "
                 "person for a value"],
}

# Replaced in tests.
_which = shutil.which
_run = subprocess.run


def _home() -> Path:
    return Path(os.path.expanduser("~"))


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _backup(path: Path, backups: Path, name: str) -> None:
    if path.exists():
        backups.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, backups / f"{name}.{_stamp()}{path.suffix}")


# ---------------------------------------------------------------- hook files (Claude Code, Codex)

def claude_settings_path() -> Path:
    return _home() / ".claude" / "settings.json"


def codex_hooks_path() -> Path:
    return Path(os.environ.get("CODEX_HOME") or _home() / ".codex") / "hooks.json"


def hook_command(agent: str = "claude-code") -> str:
    if os.name == "nt":                    # Windows: the agent runs the line through its own shell; quote as it reads
        return subprocess.list2cmdline([sys.executable, "-m", "splabs_gate.local", "hook", "--agent", agent])
    py = sys.executable
    q = f'"{py}"' if " " in py else py
    return f"{q} -m {L.HOOK_MARK} --agent {agent}"


def _is_ours(entry: dict) -> bool:
    return any(L.HOOK_MARK in str(h.get("command", "")) for h in entry.get("hooks", []) if isinstance(h, dict))


def _read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        raise SystemExit(f"{path} is not valid JSON ({exc}); fix it, then run init again. Nothing changed.")
    if not isinstance(data, dict):
        raise SystemExit(f"{path} does not hold a JSON object; nothing changed.")
    return data


def wire_hook_file(path: Path, agent: str, backups: Path) -> str:
    """Merges the gate's PreToolUse hook into a Claude Code or Codex hook file. Returns what was done."""
    data = _read_json(path)
    pre = data.setdefault("hooks", {}).setdefault("PreToolUse", [])
    cmd = hook_command(agent)
    ours = [e for e in pre if isinstance(e, dict) and _is_ours(e)]
    if len(ours) == 1 and ours[0].get("hooks", [{}])[0].get("command") == cmd:
        return "already wired"
    _backup(path, backups, f"{agent}-hooks")
    pre[:] = [e for e in pre if not (isinstance(e, dict) and _is_ours(e))]
    hook = {"type": "command", "command": cmd, "timeout": 10}
    if agent == "codex":
        hook["statusMessage"] = "splabs-gate"
    pre.append({"matcher": "*" if agent == "claude-code" else ".*", "hooks": [hook]})   # Codex reads a regex
    L._atomic_write(path, json.dumps(data, indent=2) + "\n")
    return "rewired" if ours else "wired"


def wire_claude_code(settings_path: Path, backups: Path) -> str:
    return wire_hook_file(settings_path, "claude-code", backups)


def unwire_hook_file(path: Path, agent: str, backups: Path) -> bool:
    if not path.exists():
        return False
    data = json.loads(path.read_text(encoding="utf-8") or "{}")
    pre = (data.get("hooks") or {}).get("PreToolUse") or []
    kept = [e for e in pre if not (isinstance(e, dict) and _is_ours(e))]
    if len(kept) == len(pre):
        return False
    _backup(path, backups, f"{agent}-hooks")
    if kept:
        data["hooks"]["PreToolUse"] = kept
    else:
        del data["hooks"]["PreToolUse"]
        if not data["hooks"]:
            del data["hooks"]
    L._atomic_write(path, json.dumps(data, indent=2) + "\n")
    return True


def unwire_claude_code(settings_path: Path, backups: Path) -> bool:
    return unwire_hook_file(settings_path, "claude-code", backups)


def _holds_hook(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return any(isinstance(e, dict) and _is_ours(e) for e in (data.get("hooks") or {}).get("PreToolUse") or [])


def hook_places(agent: str = "claude-code") -> list[str]:
    """Every hook file of one agent that holds the gate's hook: more than one makes it run more than once per call."""
    if agent == "codex":
        cands = [codex_hooks_path(), Path.cwd() / ".codex" / "hooks.json"]
    else:
        cands = [claude_settings_path(), Path.cwd() / ".claude" / "settings.json",
                 Path.cwd() / ".claude" / "settings.local.json"]
    return [str(p) for p in dict.fromkeys(cands) if _holds_hook(p)]


# ---------------------------------------------------------------- OpenClaw

def openclaw_config_path() -> Path:
    return Path(os.environ.get("OPENCLAW_CONFIG_PATH") or _home() / ".openclaw" / "openclaw.json")


def openclaw_entry() -> dict:
    # allowPromptModification false: the plugin decides tool calls and never rewrites a prompt (OpenClaw 2026.12.5)
    return {"enabled": True, "hooks": {"allowPromptModification": False},
            "config": {"local": True, "python": sys.executable}}


def _openclaw_snippet() -> str:
    return json.dumps({"plugins": {"entries": {PLUGIN_ID: openclaw_entry()}}}, indent=2)


def openclaw_install_command(plugin: Path, accept: bool = False) -> list[str]:
    """Installs the plugin by copy into OpenClaw's own extensions folder (`--force` overwrites an earlier copy): a
    linked install points into this Python's site-packages and vanishes without a word when that environment is
    removed. `--accept-capabilities` stands in for the person's answer to OpenClaw's capability prompt."""
    return ["openclaw", "plugins", "install", "--force", *(["--accept-capabilities"] if accept else []), str(plugin)]


def _interactive() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _ours_link(path: str, plugin: Path) -> bool:
    """A load path an earlier `splabs-gate init` wrote (a linked install of this package's plugin folder)."""
    p = Path(path)
    return str(p) == str(plugin) or (p.name == "openclaw_plugin" and p.parent.name == "splabs_gate")


def openclaw_plugin_state() -> dict | None:
    """OpenClaw's own word on the plugin (`openclaw plugins list --json`): its entry, or None when the command is
    missing or its answer cannot be read."""
    if not _which("openclaw"):
        return None
    try:
        r = _run(["openclaw", "plugins", "list", "--json"], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    text = r.stdout or ""
    try:
        data = json.loads(text[text.index("{"):])
    except ValueError:
        return None
    plugins = data.get("plugins") if isinstance(data, dict) else None
    for p in plugins or []:
        if isinstance(p, dict) and p.get("id") == PLUGIN_ID:
            return p
    return {}


def _same_files(a: Path, b: Path) -> bool:
    try:
        return all((a / n).read_bytes() == (b / n).read_bytes()
                   for n in ("index.js", "gate.js", "openclaw.plugin.json", "package.json"))
    except OSError:
        return False


def wire_openclaw(backups: Path) -> list[str]:
    """Installs the gate plugin (a copy of the package's plugin folder) and writes its entry in openclaw.json. Lines to
    print. OpenClaw asks the person to consent to the plugin's capabilities on a terminal: with one, the install runs
    attached to it; without one, nothing is changed and the exact commands are printed."""
    plugin = L.openclaw_dir()
    if plugin is None:
        return ["the plugin's files are missing from this install of splabs-gate; reinstall the package"]
    cfg_path = openclaw_config_path()
    by_hand = [f"    {' '.join(openclaw_install_command(plugin, accept=True))}",
               f"then add to {cfg_path}:", *("    " + ln for ln in _openclaw_snippet().splitlines()),
               "and run `splabs-gate init` again to check."]
    if not _which("openclaw"):
        return ["the `openclaw` command is not on PATH, so nothing was changed. Run, in your own terminal:", *by_hand]
    out = []
    state = openclaw_plugin_state() or {}
    root = Path(str(state.get("rootDir") or ""))
    if state.get("status") == "loaded" and root.is_dir() and not _ours_link(str(root), plugin) and _same_files(root, plugin):
        out.append(f"plugin already installed ({root})")
    elif not _interactive():
        return ["OpenClaw asks a person to accept the plugin's capabilities, and this is not a terminal, so nothing "
                "was changed. Run, in your own terminal:", *by_hand]
    else:
        print("  OpenClaw: installing the plugin; OpenClaw may ask you to accept its capabilities", flush=True)
        r = _run(openclaw_install_command(plugin), timeout=600)        # attached to the terminal: the person answers
        if r.returncode != 0:
            return [f"`openclaw plugins install` failed (exit {r.returncode}); nothing else was changed. To install "
                    "without the prompt, run in your own terminal:", *by_hand]
        out.append(f"plugin installed (a copy of {plugin})")
    try:
        data = _read_json(cfg_path)
    except SystemExit:
        return out + [f"{cfg_path} is JSON5 (comments or unquoted keys), which this installer does not rewrite. Add:",
                      *("    " + ln for ln in _openclaw_snippet().splitlines())]
    plugins = data.setdefault("plugins", {})
    entries = plugins.setdefault("entries", {})
    load = plugins.get("load") if isinstance(plugins.get("load"), dict) else None
    old_links = [p for p in (load or {}).get("paths") or [] if isinstance(p, str) and _ours_link(p, plugin)]
    cur = entries.get(PLUGIN_ID) if isinstance(entries.get(PLUGIN_ID), dict) else {}
    ours = openclaw_entry()             # the person's own settings in the entry (timeoutMs, onDeny) are kept
    want = {**cur, **ours, "hooks": {**(cur.get("hooks") or {}), **ours["hooks"]},
            "config": {**(cur.get("config") or {}), **ours["config"]}}
    if entries.get(PLUGIN_ID) == want and not old_links:
        return out + ["already wired"]
    _backup(cfg_path, backups, "openclaw")
    entries[PLUGIN_ID] = want
    if old_links:                       # an earlier linked install: the copy replaces it, two would load the id twice
        load["paths"] = [p for p in load["paths"] if p not in old_links]
        if not load["paths"]:
            del load["paths"]
        if not load:
            del plugins["load"]
    L._atomic_write(cfg_path, json.dumps(data, indent=2) + "\n")
    return out + [f"wired ({cfg_path}); restart the OpenClaw gateway so it loads the plugin"]


def openclaw_status() -> tuple[bool, str]:
    """(wired and loaded, what to print). The entry in openclaw.json is not enough: a load path that is gone, or a
    plugin OpenClaw does not load, leaves every action unchecked while the entry still reads as wired."""
    cfg_path = openclaw_config_path()
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except OSError:
        return False, ""
    except ValueError:
        return False, f"{cfg_path} could not be read as JSON; check it with `openclaw plugins list`"
    plugins = data.get("plugins") or {}
    e = (plugins.get("entries") or {}).get(PLUGIN_ID) or {}
    if not (e.get("enabled") and (e.get("config") or {}).get("local")):
        return False, ""
    gone = [p for p in ((plugins.get("load") or {}).get("paths") or [])
            if isinstance(p, str) and not Path(os.path.expanduser(p)).exists()]
    state = openclaw_plugin_state()
    if state is None:
        why = "the `openclaw` command is not on PATH" if not _which("openclaw") else "`openclaw plugins list` did not answer"
        extra = f"; a plugin load path is gone ({', '.join(gone)})" if gone else ""
        return False, (f"NOT CHECKED: wired in {cfg_path}, but {why}, so whether OpenClaw loads the plugin is unknown"
                       f"{extra}; until it loads, OpenClaw's actions run unchecked")
    root = str(state.get("rootDir") or "")
    if state.get("status") != "loaded" or not root or not Path(root).is_dir():
        detail = f"status {state.get('status') or 'not listed'}" + (f", load path gone: {', '.join(gone)}" if gone else "")
        return False, (f"NOT LOADED: wired in {cfg_path}, but OpenClaw does not load the plugin ({detail}); every "
                       "action of OpenClaw runs unchecked. Run `splabs-gate init` again")
    return True, f"wired in {cfg_path}, loaded from {root}"


def openclaw_wired() -> bool:
    return openclaw_status()[0]


def unwire_openclaw(backups: Path) -> bool:
    path = openclaw_config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    entries = (data.get("plugins") or {}).get("entries") or {}
    if PLUGIN_ID not in entries or not (entries[PLUGIN_ID].get("config") or {}).get("local"):
        return False                      # a remote-mode entry the person wrote is theirs, left as it is
    _backup(path, backups, "openclaw")
    del entries[PLUGIN_ID]
    L._atomic_write(path, json.dumps(data, indent=2) + "\n")
    if _which("openclaw"):
        _run(["openclaw", "plugins", "uninstall", PLUGIN_ID], capture_output=True, text=True, timeout=120)
    return True


# ---------------------------------------------------------------- the /gate skill and the local MCP server

SKILL_MARK = "splabs-gate"
CODEX_MCP_MARK = "# splabs-gate: the gate's local MCP server (written by splabs-gate init)"


def skill_source() -> Path:
    return Path(L.__file__).resolve().parent / "skill" / "SKILL.md"


def skill_path() -> Path:
    return _home() / ".claude" / "skills" / "gate" / "SKILL.md"


def install_skill() -> str:
    dst, text = skill_path(), skill_source().read_text(encoding="utf-8")
    if dst.exists():
        cur = dst.read_text(encoding="utf-8")
        if cur == text:
            return "already installed"
        if SKILL_MARK not in cur:
            return f"not installed: {dst} holds another skill named gate"
    L._atomic_write(dst, text)
    return f"installed ({dst})"


def remove_skill() -> bool:
    dst = skill_path()
    if dst.exists() and SKILL_MARK in dst.read_text(encoding="utf-8"):
        dst.unlink()
        try:
            dst.parent.rmdir()
        except OSError:
            pass
        return True
    return False


def mcp_command() -> list[str]:
    return [sys.executable, "-m", "splabs_gate.local_mcp"]


def wire_claude_mcp() -> str:
    # `-e` takes every word up to `--`, so it comes after the name (checked with the real `claude mcp add`)
    add = ["claude", "mcp", "add", "--scope", "user", L.GATE_MCP, "-e", "SPLABS_GATE_AGENT=claude-code", "--",
           *mcp_command()]
    if not _which("claude"):
        return "the `claude` command is not on PATH; run in your own terminal: " + " ".join(add)
    if _run(["claude", "mcp", "get", L.GATE_MCP], capture_output=True, text=True, timeout=60).returncode == 0:
        return "MCP server already registered"
    r = _run(add, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return f"`claude mcp add` failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[:200]}"
    return "MCP server registered (user scope)"


def codex_config_path() -> Path:
    return codex_hooks_path().parent / "config.toml"


def _codex_block() -> str:
    cmd = mcp_command()
    return (f"\n{CODEX_MCP_MARK}\n[mcp_servers.{L.GATE_MCP}]\ncommand = {json.dumps(cmd[0])}\n"
            f"args = {json.dumps(cmd[1:])}\nenv = {{ SPLABS_GATE_AGENT = \"codex\" }}\n")


def wire_codex_mcp(backups: Path) -> str:
    path = codex_config_path()
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    try:
        import tomllib
        cur = tomllib.loads(text)
    except (ImportError, ValueError) as exc:
        return f"{path} could not be read ({exc}); nothing changed. Add by hand:{_codex_block()}"
    if L.GATE_MCP in (cur.get("mcp_servers") or {}):
        return "MCP server already registered"
    _backup(path, backups, "codex-config")
    block = _codex_block()
    L._atomic_write(path, (text.rstrip("\n") + "\n" + block) if text.strip() else block.lstrip("\n"))
    return f"MCP server registered ({path})"


def unwire_codex_mcp(backups: Path) -> bool:
    path = codex_config_path()
    if not path.exists():
        return False
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    try:
        start = next(i for i, ln in enumerate(lines) if ln.strip() == CODEX_MCP_MARK)
    except StopIteration:
        return False
    end = start + 1
    while end < len(lines) and not (lines[end].startswith("[") and not lines[end].startswith(f"[mcp_servers.{L.GATE_MCP}")):
        end += 1
    _backup(path, backups, "codex-config")
    kept = lines[:start] + lines[end:]
    while kept and not kept[-1].strip():
        kept.pop()
    L._atomic_write(path, "".join(kept) + ("\n" if kept and not kept[-1].endswith("\n") else ""))
    return True


# ---------------------------------------------------------------- a person, not an agent

def confirmed_by_person(what: str) -> bool:
    """True only when a person types `yes` on the terminal. A command run by a coding agent (its environment marks it,
    and it has no terminal) is refused: an agent can never loosen its own gate."""
    marks = [k for k in AGENT_ENV if os.environ.get(k)]
    if marks:
        print(f"Refused: this looks like a command run by a coding agent ({', '.join(marks)} is set). {what} is done "
              "by a person, in their own terminal.", file=sys.stderr)
        return False
    con_in, con_out = ("CONIN$", "CONOUT$") if os.name == "nt" else ("/dev/tty", "/dev/tty")   # Windows: the console
    try:            # read and write opened apart: "r+" in text mode asks a terminal to seek, and every terminal refuses
        tty_in, tty_out = open(con_in, "r"), open(con_out, "w")
    except OSError:
        print(f"Refused: {what} needs a person at a terminal to confirm, and there is none.", file=sys.stderr)
        return False
    with tty_in, tty_out:
        tty_out.write(f"{what}. Type yes to confirm: ")
        tty_out.flush()
        return tty_in.readline().strip().lower() == "yes"


# ---------------------------------------------------------------- commands

def _found(agent: str) -> bool:
    if agent == "codex" and os.environ.get("CODEX_HOME"):
        return Path(os.environ["CODEX_HOME"]).is_dir()
    return (_home() / AGENT_DIRS[agent]).is_dir()


def cmd_init(args) -> int:
    base = L.home()
    first = not (base / "config.toml").exists()
    base.mkdir(parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    if first:
        L.write_config(args.mode)
    written = L.write_starter_tables(base)
    upgraded = L.upgrade_tables(base)
    L.connect(base).close()
    backups = base / "backups"
    print(f"splabs-gate: {base}")
    print(f"  settings  {base / 'config.toml'} ({'written, mode ' + args.mode if first else 'kept, mode ' + L.read_config(base)['mode']})")
    print(f"  tables    {base / 'tables'} ({', '.join(p.name for p in written) + ' written' if written else 'kept'})")
    print(f"  log       {base / 'gate.db'}")
    if upgraded:
        print(f"  upgraded  {', '.join(upgraded)} (the gate's own MCP tools in the menu, self-protection texts, the shell "
              "line read against the folders)")
    forced = {"claude-code": args.force_claude_code, "codex": args.force_codex, "openclaw": args.force_openclaw}
    for agent in L.AGENTS:
        if not (_found(agent) or forced[agent]):
            print(f"  {NAMES[agent]}: not found (~/{AGENT_DIRS[agent]}); run init again after installing it")
            continue
        if agent == "openclaw":
            lines = wire_openclaw(backups)
            print(f"  OpenClaw: {lines[0]}")
            for ln in lines[1:]:
                print(f"    {ln}")
            continue
        path = claude_settings_path() if agent == "claude-code" else codex_hooks_path()
        what = wire_hook_file(path, agent, backups)
        print(f"  {NAMES[agent]}: {what} ({path})")
        if agent == "codex" and what != "already wired":
            print("    open Codex and trust the splabs-gate hook in /hooks: until then Codex does not run it")
        if agent == "claude-code":
            print(f"    /gate skill: {install_skill()}")
            print(f"    {wire_claude_mcp()}")
        else:
            print(f"    {wire_codex_mcp(backups)}")
        places = hook_places(agent)
        if len(places) > 1:
            print(f"    warning: the hook is in {len(places)} files ({', '.join(places)}); it runs once per file")
    mode = L.read_config(base)["mode"]
    print()
    if mode == "shadow":
        print("Shadow mode: every call is decided and recorded, nothing is blocked. After a few days of work, read")
        print("`splabs-gate log` and `splabs-gate tools`, then switch with `splabs-gate mode enforce`.")
    print(next_steps([a for a in L.AGENTS if _found(a) or forced[a]]))
    return 0


def next_steps(agents: list[str]) -> str:
    """The last line of init, for the agents found: Claude Code has the /gate skill, the others the gate's commands."""
    if "claude-code" in agents:
        return "Try it now: splabs-gate test. To change the rules, type /gate in Claude Code."
    if "codex" in agents:
        return "Try it now: splabs-gate test. To change the rules, ask Codex (it proposes through the gate's MCP " \
               "server) or run `splabs-gate tools`; a proposal takes effect with `splabs-gate apply`."
    return "Try it now: splabs-gate test. To change the rules, run `splabs-gate tools` and `splabs-gate tools add`; " \
           "`splabs-gate status` says whether OpenClaw loads the plugin."


def _counts(db, since: str | None = None) -> dict:
    q = "SELECT agent, outcome, answered, COUNT(*) FROM decisions" + (" WHERE ts >= ?" if since else "") + " GROUP BY 1, 2, 3"
    out: dict[str, dict] = {}
    answers = {"deny": "denied", "ask": "asked", "allow": "allowed"}
    for agent, outcome, answered, n in db.execute(q, (since,) if since else ()):
        c = out.setdefault(agent, {"pass": 0, "nopass": 0, "denied": 0, "asked": 0, "allowed": 0})
        c["pass" if outcome == "pass" else "nopass"] += n
        if answered in answers:
            c[answers[answered]] += n
    return out


def cmd_status(args) -> int:
    base = L.home()
    if not (base / "config.toml").exists():
        print("splabs-gate is not set up here: run `splabs-gate init`.")
        return 1
    cfg = L.read_config(base)
    print(f"splabs-gate {base}  mode: {cfg['mode']}")
    db = L.connect(base)
    try:
        L.flush_pending(db, base)
        db.commit()
        since_iso = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() - 86400, timezone.utc).isoformat()
        last = _counts(db, since_iso)
        total = db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
        row = db.execute("SELECT AVG(ms), MAX(ms) FROM (SELECT ms FROM decisions ORDER BY id DESC LIMIT 500)").fetchone()
    finally:
        db.close()
    for agent in L.AGENTS:
        if agent == "openclaw":
            ok, wired = openclaw_status()
        else:
            places = hook_places(agent)
            wired = "wired in " + ", ".join(places) if places else ""
            if len(places) > 1:
                wired += " (warning: more than one file, so the hook runs more than once per call)"
        if not wired:
            wired = "found, NOT wired (run splabs-gate init)" if _found(agent) else "not installed"
        print(f"  {NAMES[agent]}: {wired}")
        c = last.get(agent)
        if c:
            print(f"    last 24 h: {c['pass']} pass, {c['nopass']} do not pass ({c['denied']} refused, "
                  f"{c['asked']} asked a person, {c['allowed']} allowed by the gate)")
        if wired.startswith("wired"):
            for line in COVERAGE[agent]:
                print(f"    - {line}")
    team = L.find_team(os.getcwd())
    if team:
        print(f"  team rules for this folder: {team} (they only tighten; `splabs-gate team check` shows them)")
    print(f"  decisions in all: {total}")
    if row and row[0] is not None:
        print(f"  time inside the gate (last 500 calls): mean {row[0]:.1f} ms, worst {row[1]:.1f} ms")
    print("  what the gate does not see, for every agent:")
    print("    - what a command does once it runs: it reads the line an agent asks to run (`npm test`), not the script")
    print("    - a shell line is recorded and passes unless it names the gate's own files or command; a line that")
    print("      builds those names piece by piece is not caught. For a team, pin the hook with the agent's managed")
    print("      settings (Claude Code's managed settings, Codex's requirements.toml) so it cannot be removed.")
    print("    - MCP and plugin tools are in the menu only by name: `splabs-gate tools` lists the ones seen")
    return 0


def cmd_log(args) -> int:
    db = L.connect()
    try:
        rows = db.execute("SELECT ts, agent, tool, outcome, rule, reason, answered, args FROM decisions "
                          "ORDER BY id DESC LIMIT ?", (args.n,)).fetchall()
    finally:
        db.close()
    short = {"claude-code": "claude", "codex": "codex", "openclaw": "claw"}
    for ts, agent, tool, outcome, rule, reason, answered, a in reversed(rows):
        what = ""
        try:
            d = json.loads(a or "{}")
            what = d.get("command") or d.get("path") or d.get("url") or ""
        except ValueError:
            pass
        mark = "pass " if outcome == "pass" else "STOP "
        tail = f"  [{rule}: {reason}]" if outcome != "pass" else ""
        ans = f" -> {answered}" if answered != "none" else ""
        print(f"{ts[:19]} {short.get(agent, agent):<6} {mark}{tool:<10} {str(what)[:80]}{ans}{tail}")
    if not rows:
        print("No decisions yet.")
    return 0


def cmd_test(args) -> int:
    target = str(L.home() / "config.toml")
    event = {"hook_event_name": "PreToolUse", "session_id": "splabs-gate-test", "tool_name": "Write",
             "tool_input": {"file_path": target, "content": "mode = \"shadow\"\n"}, "cwd": os.getcwd()}
    answer = L.handle(event)
    db = L.connect()
    try:
        outcome, rule, reason = db.execute("SELECT outcome, rule, reason FROM decisions ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        db.close()
    print(f"An agent asks to write {target} (to switch the gate off).")
    print(f"The gate: {'passes' if outcome == 'pass' else 'does not pass'} ({rule}: {reason})")
    if answer:
        print("In this mode the agent's call is refused, and the model reads that reason.")
    else:
        print("In shadow mode the call would run: the decision is only recorded (see `splabs-gate log`).")
    print("Nothing was written.")
    return 0 if outcome != "pass" else 1


def cmd_mode(args) -> int:
    order = {"shadow": 0, "decide": 1, "enforce": 1}
    cur = L.read_config()["mode"]
    if args.mode == cur:
        print(f"Already in {cur} mode.")
        return 0
    if order[args.mode] < order[cur] and not confirmed_by_person(f"Switch the gate from {cur} to {args.mode}"):
        return 1
    L.write_config(args.mode)
    print(f"Mode: {args.mode}.")
    return 0


def cmd_tools(args) -> int:
    base = L.home()
    if args.action == "add":
        if not args.name:
            print("usage: splabs-gate tools add NAME [--agent claude-code|codex|openclaw]", file=sys.stderr)
            return 2
        if args.name in P.PROTECTED_TOOLS:
            print(f"Refused: {args.name} is part of the gate's own protection (it changes the agent's configuration "
                  "or the gate itself); it is not added to the menu.", file=sys.stderr)
            return 1
        if not confirmed_by_person(f"Add the tool {args.name} to {NAMES[args.agent]}'s menu (calls to it will pass)"):
            return 1
        path = base / "tables" / L.read_config(base)["tables"].get(args.agent, L.TABLES[args.agent])
        table = json.loads(path.read_text(encoding="utf-8"))
        table["doors"].setdefault(args.name, {"form": {"arguments": "object"}})
        table["version"] = int(table.get("version", 0)) + 1
        L._atomic_write(path, json.dumps(table, indent=1, sort_keys=True) + "\n")
        print(f"{args.name} is in {NAMES[args.agent]}'s menu (table version {table['version']}).")
        return 0
    db = L.connect(base)
    try:
        rows = db.execute("SELECT agent, tool, COUNT(*) FROM decisions WHERE rule = 'menu' GROUP BY 1, 2 "
                          "ORDER BY 3 DESC").fetchall()
    finally:
        db.close()
    if not rows:
        print("Every tool seen so far is in the menu.")
    for agent, tool, n in rows:
        print(f"{n:6d}  {agent:<12} {tool}")
    if rows:
        print("Add one with: splabs-gate tools add NAME --agent AGENT   (in your own terminal)")
    return 0


def cmd_uninstall(args) -> int:
    if not confirmed_by_person("Remove the gate from Claude Code, Codex and OpenClaw"):
        return 1
    backups = L.home() / "backups"
    done = {"Claude Code": unwire_hook_file(claude_settings_path(), "claude-code", backups),
            "Codex": unwire_hook_file(codex_hooks_path(), "codex", backups),
            "OpenClaw": unwire_openclaw(backups)}
    for name, d in done.items():
        print(f"{name}: {'removed' if d else 'was not wired'}")
    print(f"/gate skill: {'removed' if remove_skill() else 'was not installed'}")
    print(f"Codex MCP server: {'removed' if unwire_codex_mcp(backups) else 'was not registered'}")
    if _which("claude"):
        r = _run(["claude", "mcp", "remove", "--scope", "user", L.GATE_MCP], capture_output=True, text=True, timeout=60)
        print(f"Claude Code MCP server: {'removed' if r.returncode == 0 else 'was not registered'}")
    print(f"Your log, tables and backups stay in {L.home()}; delete the folder to remove them.")
    return 0


def cmd_proposals(args) -> int:
    rows = P.pending()
    if not rows:
        print("No pending proposals. Type /gate in Claude Code to propose a change.")
    for r in rows:
        print(f"{r['id']}  {r['created'][:16]}  {NAMES.get(r['agent'], r['agent'])}  {r.get('why', '')[:70]}")
        for ln in r.get("changes", []):
            print(f"    {ln}")
    if rows:
        print("Read one and apply it with: splabs-gate apply ID   (or drop it: splabs-gate reject ID)")
    return 0


def _print_replay(rep: dict) -> None:
    print(f"On your last {rep['decisions_replayed']} decisions it would have stopped {rep['pass_to_nopass']} that passed, "
          f"let through {rep['nopass_to_pass']} that were stopped, and changed the permission answer of "
          f"{rep['permission_changed']}.")
    for ex in rep["examples"]:
        print(f"    #{ex['id']} {ex['ts']} {ex['tool']} {ex['call'][:70]}: {ex['before']} -> {ex['after']}")


def cmd_apply(args) -> int:
    try:
        pv = P.preview(args.id)
    except P.ProposalError as e:
        print(f"Not applied: {e}", file=sys.stderr)
        return 1
    rec = pv["proposal"]
    print(f"Proposal {rec['id']} for {NAMES.get(rec['agent'], rec['agent'])}, made {rec['created'][:16]} UTC.")
    if rec.get("why"):
        print(f"Asked for: {rec['why']}")
    print("It changes:")
    for ln in pv["changes"]:
        print(f"    {ln}")
    _print_replay(pv["replay"])
    if not confirmed_by_person(f"Apply proposal {rec['id']} to {NAMES.get(rec['agent'], rec['agent'])}'s rules"):
        print("Not applied.")
        return 1
    P.apply(args.id)
    print("Applied. The old tables are in ~/.splabs-gate/backups.")
    return 0


def cmd_reject(args) -> int:
    try:
        P.reject(args.id)
    except P.ProposalError as e:
        print(str(e), file=sys.stderr)
        return 1
    print(f"Proposal {args.id} dropped.")
    return 0


# ---------------------------------------------------------------- packs

def cmd_rules(args) -> int:
    if args.action == "list":
        for name, path in K.builtin().items():
            try:
                pk = K.verify(path)
            except K.PackError as e:
                print(f"{name:<15} REFUSED: {e}")
                continue
            on = [NAMES[a] for a, v in K.applied(pk).items() if v]
            print(f"{name:<15} v{pk['version']} {pk['licence']:<10} {pk['description']}")
            if on:
                print(f"{'':<15} applied for {', '.join(on)}")
        print("Add one with: splabs-gate rules add NAME   (or a signed pack file: splabs-gate rules add path/to/pack.json)")
        return 0
    if not args.name:
        print(f"usage: splabs-gate rules {args.action} NAME|FILE", file=sys.stderr)
        return 2
    try:
        pk, path = K.load(args.name)
    except K.PackError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 1
    agents = [args.agent] if args.agent else [a for a in pk["ops"] if (L.home() / "tables" / L.TABLES[a]).exists()]
    if args.action == "show":
        print(f"{pk['name']} v{pk['version']} ({pk['licence']}, signature checked): {pk['description']}")
        for a in agents:
            print(f"  {NAMES[a]}: {json.dumps(pk['ops'].get(a, []))[:400]}")
        return 0
    made = []
    try:
        for a in agents:
            if a in pk["ops"]:
                made.append(P.propose(a, pk["ops"][a], why=f"pack {pk['name']} v{pk['version']}", layer="pack",
                                      pack=pk["name"]))
    except P.ProposalError as e:
        for m in made:
            P.reject(m["id"])
        print(f"Not applied: {e}", file=sys.stderr)
        return 1
    print(f"Pack {pk['name']} v{pk['version']} ({pk['licence']}, signature checked): {pk['description']}")
    for m in made:
        print(f"{NAMES[m['agent']]}:")
        for ln in m["changes"]:
            print(f"    {ln}")
        _print_replay(m["replay"])
    if not confirmed_by_person(f"Apply the pack {pk['name']} to {', '.join(NAMES[m['agent']] for m in made)}"):
        for m in made:
            P.reject(m["id"])
        print("Not applied.")
        return 1
    for m in made:
        P.apply(m["id"])
    print("Applied. The old tables are in ~/.splabs-gate/backups.")
    return 0


# ---------------------------------------------------------------- the team's rules

TEAM_TEMPLATE = {
    "version": 1,
    "about": "The team's rules for splabs-gate, laid over each person's own. They may only tighten: an operation that "
             "would let something through is left out. Operations as in `splabs-gate` proposals; \"*\" is every agent.",
    "agents": {"*": [], "claude-code": [], "codex": [], "openclaw": []},
}


def cmd_team(args) -> int:
    if args.action == "init":
        path = Path.cwd() / L.TEAM_FILE
        if path.exists():
            print(f"{path} is already there.")
            return 0
        L._atomic_write(path, json.dumps(TEAM_TEMPLATE, indent=2) + "\n")
        print(f"Wrote {path}. Add operations, commit it, and every teammate's gate applies them in this repository.")
        return 0
    path = L.find_team(os.getcwd())
    if path is None:
        print("No .splabs-gate/team.json here or in any folder above.")
        return 0
    print(f"Team rules: {path}")
    bad = False
    for agent in L.AGENTS:
        try:
            _, t, _, p = P.tables(agent)
        except FileNotFoundError:
            continue
        try:
            _, _, changes, left_out = L.apply_team(agent, t, p, os.getcwd())
        except ValueError as e:
            print(f"  {NAMES[agent]}: the file cannot be read ({e})")
            bad = True
            continue
        if changes or left_out:
            print(f"  {NAMES[agent]}:")
            for ln in changes:
                print(f"    applies: {ln}")
            for ln in left_out:
                print(f"    LEFT OUT: {ln}")
                bad = True
    return 1 if bad else 0


# ---------------------------------------------------------------- report

def report_data(days: int, base: Path | None = None) -> dict:
    base = base or L.home()
    since = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() - days * 86400, timezone.utc).isoformat()
    db = L.connect(base)
    try:
        L.flush_pending(db, base)
        db.commit()
        per = _counts(db, since)
        top = db.execute("SELECT agent, rule, reason, COUNT(*) FROM decisions WHERE ts >= ? AND outcome != 'pass' "
                         "GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 15", (since,)).fetchall()
        daily = db.execute("SELECT substr(ts, 1, 10), SUM(outcome = 'pass'), SUM(outcome != 'pass') FROM decisions "
                           "WHERE ts >= ? GROUP BY 1 ORDER BY 1", (since,)).fetchall()
        ms = db.execute("SELECT AVG(ms), MAX(ms) FROM decisions WHERE ts >= ?", (since,)).fetchone()
    finally:
        db.close()
    return {"days": days, "since": since[:10], "mode": L.read_config(base)["mode"], "per_agent": per,
            "top_rules": [{"agent": a, "rule": r, "reason": why, "count": n} for a, r, why, n in top],
            "daily": [{"day": d, "pass": int(p or 0), "nopass": int(q or 0)} for d, p, q in daily],
            "hook_ms": {"mean": round(ms[0] or 0, 1), "worst": round(ms[1] or 0, 1)}}


def _html(d: dict) -> str:
    import html as h
    rows = "".join(
        f"<tr><td>{h.escape(NAMES.get(a, a))}</td><td>{c['pass']}</td><td>{c['nopass']}</td><td>{c['denied']}</td>"
        f"<td>{c['asked']}</td><td>{c['allowed']}</td></tr>" for a, c in d["per_agent"].items())
    peak = max([x["pass"] + x["nopass"] for x in d["daily"]] or [1])
    bars = "".join(
        f"<div class=day><div class=bar><span class=stop style='height:{100 * x['nopass'] / peak:.1f}%'></span>"
        f"<span class=pass style='height:{100 * x['pass'] / peak:.1f}%'></span></div><small>{x['day'][5:]}</small></div>"
        for x in d["daily"])
    top = "".join(f"<tr><td>{h.escape(NAMES.get(t['agent'], t['agent']))}</td><td><code>{h.escape(t['rule'])}</code></td>"
                  f"<td>{h.escape(t['reason'] or '')}</td><td>{t['count']}</td></tr>" for t in d["top_rules"])
    return f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>splabs-gate report</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;color:#1f2937}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}td,th{{border-bottom:1px solid #e5e7eb;padding:.4rem;text-align:left}}
th{{font-weight:600}}.days{{display:flex;gap:6px;align-items:flex-end;height:160px}}.day{{flex:1;text-align:center}}
.bar{{height:130px;display:flex;flex-direction:column;justify-content:flex-end}}.pass{{background:#6366f1;display:block}}
.stop{{background:#f59e0b;display:block}}small{{color:#6b7280}}code{{font-size:13px}}</style></head><body>
<h1>splabs-gate: the last {d['days']} days</h1>
<p>Mode: <b>{h.escape(d['mode'])}</b>. Decided on this machine; nothing here was sent anywhere. Time inside the gate: mean
{d['hook_ms']['mean']} ms, worst {d['hook_ms']['worst']} ms.</p>
<h2>Per agent</h2><table><tr><th>Agent</th><th>Passed</th><th>Did not pass</th><th>Refused</th><th>Asked a person</th>
<th>Allowed by the gate</th></tr>{rows}</table>
<h2>Each day</h2><div class=days>{bars}</div><p><small>indigo: passed, amber: did not pass</small></p>
<h2>The rules that stopped calls</h2><table><tr><th>Agent</th><th>Rule</th><th>Reason the agent read</th><th>Calls</th></tr>{top}</table>
</body></html>
"""


def cmd_report(args) -> int:
    d = report_data(args.days)
    print(f"splabs-gate, the last {d['days']} days (since {d['since']}), mode {d['mode']}:")
    if not d["per_agent"]:
        print("  no decisions yet")
    for a, c in d["per_agent"].items():
        print(f"  {NAMES.get(a, a):<12} {c['pass']:>6} passed  {c['nopass']:>5} did not pass  ({c['denied']} refused, "
              f"{c['asked']} asked a person, {c['allowed']} allowed by the gate)")
    for t in d["top_rules"][:5]:
        print(f"    {t['count']:>5}  {t['rule']}: {(t['reason'] or '')[:80]}")
    path = L.home() / "report.html"
    L._atomic_write(path, _html(d))
    print(f"The same as a page: {path}")
    if args.json:
        print(json.dumps(d, indent=1))
    return 0


# ---------------------------------------------------------------- flow and map (read the log, never decide)

def _intel_sessions(args):
    from . import intel as I
    base = L.home()
    settings = I.load_settings(base, Path(args.settings) if args.settings else None)
    rows = I.local_rows(base, args.days, args.agent)
    return I, settings, I.read_sessions(rows, settings, L.user_home())


def cmd_flow(args) -> int:
    I, settings, sessions = _intel_sessions(args)
    d = I.flow(sessions, settings)
    print(f"How each agent works, the last {args.days} days:")
    if not d["agents"]:
        print("  no decisions yet")
    for a in d["agents"]:
        usual = ", ".join(f"{k} {v:.0f}%" for k, v in a["usual_share"].items() if v)
        print(f"  {NAMES.get(a['agent'], a['agent'])}: {a['sessions']} sessions, {a['steps']} steps; usual session: {usual}")
        for dp in a["departures"][:10]:
            what = [f"{n['what']} {n['value']}" for n in dp["new"][:4]] + [f"{u['kind']} {u['share']}% (usual {u['median']}%)"
                                                                         for u in dp["unusual"]]
            print(f"    departs: session {dp['session']} ({(dp['first'] or '')[:16]}): {'; '.join(what)}")
    path = L.home() / "flow.html"
    L._atomic_write(path, I.flow_html(d, args.days))
    print(f"The same as a page: {path}")
    if args.json:
        print(json.dumps(d, indent=1))
    return 0


def cmd_map(args) -> int:
    I, settings, sessions = _intel_sessions(args)
    if args.show_settings:
        print(I.settings_toml(settings), end="")
        print(f"# keep it as {L.home() / 'intel.toml'} and edit it; the defaults stay underneath")
        return 0
    d = I.reach_map(sessions, settings)
    print(f"What each agent reaches, the last {args.days} days:")
    if not d["agents"]:
        print("  no decisions yet")
    for a in d["agents"]:
        tiers = ", ".join(f"{t} {n}" for t, n in sorted(a["paths_by_tier"].items()))
        print(f"  {NAMES.get(a['agent'], a['agent'])}: {len(a['paths'])} paths ({tiers}), {len(a['hosts'])} hosts, "
              f"{len(a['credentials'])} credentials")
        if a["sensitive_written"]:
            print("    sensitive paths written: " + ", ".join(a["sensitive_written"][:8]))
        if a["hosts_written_outside"]:
            print("    outside hosts written to: " + ", ".join(a["hosts_written_outside"][:8]))
        if a["credentials_unpaired"]:
            print("    credentials used with a host your settings do not pair them with: " + ", ".join(a["credentials_unpaired"]))
    path = L.home() / "map.html"
    L._atomic_write(path, I.map_html(d, args.days))
    print(f"The same as a page: {path}")
    if args.json:
        print(json.dumps(d, indent=1))
    return 0


# ---------------------------------------------------------------- sharing (opt-in)

def cmd_share(args) -> int:
    st = SH.state()
    if args.action == "status":
        if st.get("enabled"):
            n = len(SH.waiting())
            print(f"Sharing is ON since {st.get('consented_at')} to {st.get('url')} "
                  f"({'with' if st.get('include_args', True) else 'without'} arguments). {n} decisions waiting: "
                  "`splabs-gate share send` sends them, `splabs-gate share off` stops.")
        else:
            print("Sharing is OFF: nothing leaves this machine. `splabs-gate share preview` shows what would be sent.")
        return 0
    if args.action == "off":
        SH.disable()
        print("Sharing is off, and the key is forgotten.")
        return 0
    if args.action == "preview":
        for rec in SH.preview(n=args.n, include_args=not args.no_args):
            print(json.dumps(rec, indent=1, ensure_ascii=False))
        return 0
    if args.action == "send":
        out = SH.send()
        print(f"Sent {out['sent']} decisions: {out['status']}")
        return 0 if out["status"] == "done" else 1
    # on
    key = args.key or os.environ.get("SPLABS_GATE_KEY", "")
    if not key:
        print("usage: splabs-gate share on --key psa_gate_... [--url https://splabs.io] [--no-args]", file=sys.stderr)
        return 2
    print("Turning sharing on sends, from now on, each decision of your agents to your own account at "
          f"{args.url}, when you run `splabs-gate share send`. Per decision: the agent, a hashed session id, the tool, "
          f"{'the arguments as your log keeps them (secrets redacted), ' if not args.no_args else ''}the shape of the "
          "call, the outcome, the rule and its reason, the table and the time. Your home folder is written ~ and the "
          "folder the agent worked in is not sent. Examples from your log:")
    for rec in SH.preview(n=2, include_args=not args.no_args):
        print(json.dumps(rec, indent=1, ensure_ascii=False))
    ok, why = SH.check_key(args.url, key)
    if not ok:
        print(f"Not turned on: {why}", file=sys.stderr)
        return 1
    if not confirmed_by_person(f"Share your agents' decisions with your account at {args.url}"):
        print("Sharing stays off.")
        return 1
    SH.enable(args.url, key, include_args=not args.no_args)
    print("Sharing is on. Send what is waiting with `splabs-gate share send` (the hook itself never sends).")
    return 0


def cmd_otel(args) -> int:
    st = OT.state()
    if args.action == "status":
        if st.get("enabled"):
            print(f"The OpenTelemetry export is ON since {st.get('consented_at')}: the {st.get('source', 'local')} "
                  f"decisions to {OT.logs_url(st['endpoint'])} ({'with' if st.get('include_args', True) else 'without'} "
                  "arguments). `splabs-gate otel send` sends what is waiting, `splabs-gate otel off` stops.")
        else:
            print("The OpenTelemetry export is OFF: nothing leaves this machine. `splabs-gate otel preview` shows what "
                  "would be sent.")
        return 0
    if args.action == "off":
        OT.disable()
        print("The OpenTelemetry export is off, and its keys are forgotten.")
        return 0
    source = "account" if args.account else "local"
    key = args.key or os.environ.get("SPLABS_GATE_KEY", "")
    if source == "account" and not key:
        print("usage: splabs-gate otel on --account --key psa_gate_... [--url https://splabs.io]", file=sys.stderr)
        return 2
    if args.action == "preview":
        for rec in OT.preview(source, include_args=not args.no_args, n=args.n, url=args.url, key=key):
            print(json.dumps(rec, indent=1, ensure_ascii=False))
        return 0
    if args.action == "send":
        out = OT.send()
        extra = f", {out['rejected_by_receiver']} refused by the receiver" if out.get("rejected_by_receiver") else ""
        print(f"Sent {out['sent']} decisions{extra}: {out['status']}")
        return 0 if out["status"] in ("done",) or out["status"].startswith("more waiting") else 1
    # on
    endpoint = args.endpoint or OT.default_endpoint()
    headers = OT.parse_headers(args.header or [os.environ.get("OTEL_EXPORTER_OTLP_HEADERS", "")])
    where = f"your account at {args.url}" if source == "account" else "this machine's log"
    print(f"Turning the export on sends, from now on, each decision of {where} to the OpenTelemetry receiver at "
          f"{OT.logs_url(endpoint)}, as a log record, when you run `splabs-gate otel send`. Per decision: the agent, "
          f"the tool, the outcome, the rule and its reason, the table and its version, a session id, the time"
          f"{', and the call as the log keeps it (secrets redacted)' if not args.no_args else ''}. Your home folder is "
          "written ~. Examples:")
    try:
        for rec in OT.preview(source, include_args=not args.no_args, n=2, url=args.url, key=key):
            print(json.dumps(rec, indent=1, ensure_ascii=False))
    except RuntimeError as e:
        print(f"Not turned on: {e}", file=sys.stderr)
        return 1
    ok, why = OT.check_endpoint(endpoint, headers)
    if not ok:
        print(f"Not turned on: {why}", file=sys.stderr)
        return 1
    if not confirmed_by_person(f"Send your agents' decisions to the OpenTelemetry receiver at {OT.logs_url(endpoint)}"):
        print("The export stays off.")
        return 1
    OT.enable(endpoint, headers, include_args=not args.no_args, source=source, url=args.url, key=key)
    print("The export is on. Send what is waiting with `splabs-gate otel send` (the hook itself never sends).")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="splabs-gate", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="set up ~/.splabs-gate and wire the agents found")
    s.add_argument("--mode", choices=L.MODES, default="shadow")
    s.add_argument("--claude-code", dest="force_claude_code", action="store_true", help="wire Claude Code even if ~/.claude is missing")
    s.add_argument("--codex", dest="force_codex", action="store_true", help="wire Codex even if ~/.codex is missing")
    s.add_argument("--openclaw", dest="force_openclaw", action="store_true", help="wire OpenClaw even if ~/.openclaw is missing")
    s.set_defaults(fn=cmd_init)
    sub.add_parser("status", aliases=["doctor"], help="what is wired and what the gate sees").set_defaults(fn=cmd_status)
    s = sub.add_parser("log", help="the latest decisions")
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(fn=cmd_log)
    sub.add_parser("test", help="see the gate stop a harmless call").set_defaults(fn=cmd_test)
    s = sub.add_parser("mode", help="shadow | enforce | decide")
    s.add_argument("mode", choices=L.MODES)
    s.set_defaults(fn=cmd_mode)
    s = sub.add_parser("tools", help="tools seen that are not in the menu")
    s.add_argument("action", nargs="?", choices=["list", "add"], default="list")
    s.add_argument("name", nargs="?")
    s.add_argument("--agent", choices=L.AGENTS, default="claude-code")
    s.set_defaults(fn=cmd_tools)
    sub.add_parser("uninstall", help="remove the gate from every agent").set_defaults(fn=cmd_uninstall)
    sub.add_parser("proposals", help="rule changes proposed through /gate").set_defaults(fn=cmd_proposals)
    s = sub.add_parser("apply", help="read a proposal and apply it (asks you to confirm)")
    s.add_argument("id")
    s.set_defaults(fn=cmd_apply)
    s = sub.add_parser("reject", help="drop a proposal")
    s.add_argument("id")
    s.set_defaults(fn=cmd_reject)
    s = sub.add_parser("rules", help="ready-made rule packs, signed")
    s.add_argument("action", nargs="?", choices=["list", "show", "add"], default="list")
    s.add_argument("name", nargs="?")
    s.add_argument("--agent", choices=L.AGENTS)
    s.set_defaults(fn=cmd_rules)
    s = sub.add_parser("team", help="the team's rules in the repository")
    s.add_argument("action", nargs="?", choices=["init", "check"], default="check")
    s.set_defaults(fn=cmd_team)
    s = sub.add_parser("share", help="send the log to your own hosted account (off unless you turn it on)")
    s.add_argument("action", nargs="?", choices=["status", "on", "off", "preview", "send"], default="status")
    s.add_argument("--key", default="")
    s.add_argument("--url", default="https://splabs.io")
    s.add_argument("--no-args", action="store_true", help="leave the calls' arguments out")
    s.add_argument("-n", type=int, default=3)
    s.set_defaults(fn=cmd_share)
    s = sub.add_parser("otel", help="send the decisions to an OpenTelemetry receiver (off unless you turn it on)")
    s.add_argument("action", nargs="?", choices=["status", "on", "off", "preview", "send"], default="status")
    s.add_argument("--endpoint", default="", help="the receiver, e.g. http://localhost:4318 (default: OTEL_EXPORTER_OTLP_ENDPOINT)")
    s.add_argument("--header", action="append", help="key=value sent with each request (default: OTEL_EXPORTER_OTLP_HEADERS)")
    s.add_argument("--account", action="store_true", help="send the hosted account's tape instead of this machine's log")
    s.add_argument("--key", default="")
    s.add_argument("--url", default="https://splabs.io")
    s.add_argument("--no-args", action="store_true", help="leave the calls' arguments out")
    s.add_argument("-n", type=int, default=3)
    s.set_defaults(fn=cmd_otel)
    s = sub.add_parser("report", help="counts per agent, and report.html")
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_report)
    for name, fn, what in (("flow", cmd_flow, "how each agent works, and flow.html"),
                           ("map", cmd_map, "what each agent reaches, and map.html")):
        s = sub.add_parser(name, help=what)
        s.add_argument("--days", type=int, default=30)
        s.add_argument("--agent", default=None)
        s.add_argument("--settings", default="", help="a settings file other than ~/.splabs-gate/intel.toml")
        s.add_argument("--json", action="store_true")
        if name == "map":
            s.add_argument("--show-settings", action="store_true", help="print the settings in force, as a file to keep")
        s.set_defaults(fn=fn, show_settings=False)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
