"""`splabs-gate`: the gate on your own machine, in front of your coding agents.

    splabs-gate init                 create ~/.splabs-gate (settings, local log, starter tables), wire Claude Code
    splabs-gate status               what is wired, the mode, the counts, what the gate cannot see
    splabs-gate log [-n 20]          the latest decisions
    splabs-gate test                 a harmless call the gate stops, to see it act
    splabs-gate mode MODE            shadow | enforce | decide (loosening asks you to confirm in your terminal)
    splabs-gate tools [add NAME]     tools seen that are not in the menu; add one (asks you to confirm)
    splabs-gate uninstall            remove the gate's hook from Claude Code (asks you to confirm)

Everything is decided on this machine (`splabs_gate.local`): no server, no key, no network. Nothing is sent anywhere.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import local as L

AGENTS = {"claude-code": ".claude", "codex": ".codex", "openclaw": ".openclaw"}
# Environment variables set in the shells that coding agents start: a command run by an agent never loosens the gate.
AGENT_ENV = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
             "OPENCLAW_SESSION", "CURSOR_AGENT")


# ---------------------------------------------------------------- Claude Code's settings

def claude_settings_path() -> Path:
    return Path(os.path.expanduser("~")) / ".claude" / "settings.json"


def hook_command() -> str:
    py = sys.executable
    q = f'"{py}"' if " " in py else py
    return f"{q} -m {L.HOOK_MARK} --agent claude-code"


def _is_ours(entry: dict) -> bool:
    return any(L.HOOK_MARK in str(h.get("command", "")) for h in entry.get("hooks", []) if isinstance(h, dict))


def wire_claude_code(settings_path: Path, backups: Path) -> str:
    """Merges the gate's PreToolUse hook into Claude Code's user settings. Every other key and hook is kept; the file
    is backed up first; running it again changes nothing. Returns what was done."""
    data: dict = {}
    if settings_path.exists():
        raw = settings_path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{settings_path} is not valid JSON ({exc}); fix it, then run init again. Nothing changed.")
        if not isinstance(data, dict):
            raise SystemExit(f"{settings_path} does not hold a JSON object; nothing changed.")
    hooks = data.setdefault("hooks", {})
    pre = hooks.setdefault("PreToolUse", [])
    cmd = hook_command()
    ours = [e for e in pre if isinstance(e, dict) and _is_ours(e)]
    if len(ours) == 1 and ours[0].get("hooks", [{}])[0].get("command") == cmd:
        return "already wired"
    if settings_path.exists():
        backups.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        shutil.copy2(settings_path, backups / f"claude-settings.{stamp}.json")
    pre[:] = [e for e in pre if not (isinstance(e, dict) and _is_ours(e))]
    pre.append({"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": 10}]})
    L._atomic_write(settings_path, json.dumps(data, indent=2) + "\n")
    return "rewired" if ours else "wired"


def unwire_claude_code(settings_path: Path, backups: Path) -> bool:
    if not settings_path.exists():
        return False
    data = json.loads(settings_path.read_text(encoding="utf-8") or "{}")
    pre = (data.get("hooks") or {}).get("PreToolUse") or []
    kept = [e for e in pre if not (isinstance(e, dict) and _is_ours(e))]
    if len(kept) == len(pre):
        return False
    backups.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    shutil.copy2(settings_path, backups / f"claude-settings.{stamp}.json")
    if kept:
        data["hooks"]["PreToolUse"] = kept
    else:
        del data["hooks"]["PreToolUse"]
        if not data["hooks"]:
            del data["hooks"]
    L._atomic_write(settings_path, json.dumps(data, indent=2) + "\n")
    return True


def hook_places() -> list[str]:
    """Every settings file that holds the gate's hook: more than one makes it run twice on each call."""
    out = []
    cands = [claude_settings_path(), Path.cwd() / ".claude" / "settings.json", Path.cwd() / ".claude" / "settings.local.json"]
    for p in dict.fromkeys(cands):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if any(isinstance(e, dict) and _is_ours(e) for e in (data.get("hooks") or {}).get("PreToolUse") or []):
            out.append(str(p))
    return out


# ---------------------------------------------------------------- a person, not an agent

def confirmed_by_person(what: str) -> bool:
    """True only when a person types `yes` on the terminal. A command run by a coding agent (its environment marks it,
    and it has no terminal) is refused: an agent can never loosen its own gate."""
    marks = [k for k in AGENT_ENV if os.environ.get(k)]
    if marks:
        print(f"Refused: this looks like a command run by a coding agent ({', '.join(marks)} is set). {what} is done "
              "by a person, in their own terminal.", file=sys.stderr)
        return False
    try:
        tty = open("/dev/tty", "r+")
    except OSError:
        print(f"Refused: {what} needs a person at a terminal to confirm, and there is none.", file=sys.stderr)
        return False
    with tty:
        tty.write(f"{what}. Type yes to confirm: ")
        tty.flush()
        return tty.readline().strip().lower() == "yes"


# ---------------------------------------------------------------- commands

def cmd_init(args) -> int:
    base = L.home()
    first = not (base / "config.toml").exists()
    base.mkdir(parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    if first:
        L.write_config(args.mode)
    written = L.write_starter_tables(base)
    db = L.connect(base)
    db.close()
    found = {a: (Path(os.path.expanduser("~")) / d).is_dir() for a, d in AGENTS.items()}
    print(f"splabs-gate: {base}")
    print(f"  settings  {base / 'config.toml'} ({'written, mode ' + args.mode if first else 'kept, mode ' + L.read_config(base)['mode']})")
    print(f"  tables    {base / 'tables'} ({', '.join(p.name for p in written) + ' written' if written else 'kept'})")
    print(f"  log       {base / 'gate.db'}")
    if found["claude-code"] or args.force_claude_code:
        what = wire_claude_code(claude_settings_path(), base / "backups")
        print(f"  Claude Code: {what} ({claude_settings_path()})")
    else:
        print("  Claude Code: not found (~/.claude); run init again after installing it, or pass --claude-code")
    for a in ("codex", "openclaw"):
        if found[a]:
            print(f"  {a}: found, not wired yet (the next release of splabs-gate wires it)")
    places = hook_places()
    if len(places) > 1:
        print(f"  warning: the hook is in {len(places)} settings files ({', '.join(places)}); it runs once per file")
    mode = L.read_config(base)["mode"]
    print()
    if mode == "shadow":
        print("Shadow mode: every call is decided and recorded, nothing is blocked. After a few days of work, read")
        print("`splabs-gate log` and `splabs-gate tools`, then switch with `splabs-gate mode enforce`.")
    print("Try it now: splabs-gate test")
    return 0


def _counts(db, since: str | None = None) -> dict:
    q = "SELECT outcome, answered, COUNT(*) FROM decisions" + (" WHERE ts >= ?" if since else "") + " GROUP BY 1, 2"
    out = {"pass": 0, "nopass": 0, "denied": 0, "asked": 0, "allowed": 0}
    answers = {"deny": "denied", "ask": "asked", "allow": "allowed"}
    for outcome, answered, n in db.execute(q, (since,) if since else ()):
        out["pass" if outcome == "pass" else "nopass"] += n
        if answered in answers:
            out[answers[answered]] += n
    return out


def cmd_status(args) -> int:
    base = L.home()
    if not (base / "config.toml").exists():
        print("splabs-gate is not set up here: run `splabs-gate init`.")
        return 1
    cfg = L.read_config(base)
    print(f"splabs-gate {base}  mode: {cfg['mode']}")
    places = hook_places()
    print(f"  Claude Code: {'wired in ' + ', '.join(places) if places else 'NOT wired (run splabs-gate init)'}")
    if len(places) > 1:
        print("  warning: wired in more than one settings file, so the hook runs more than once per call")
    for a in ("codex", "openclaw"):
        if (Path(os.path.expanduser("~")) / AGENTS[a]).is_dir():
            print(f"  {a}: found, not wired by this release")
    db = L.connect(base)
    try:
        L.flush_pending(db, base)
        db.commit()
        since_iso = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() - 86400, timezone.utc).isoformat()
        all_, last = _counts(db), _counts(db, since_iso)
        total = all_["pass"] + all_["nopass"]
        print(f"  decisions: {total} in all; last 24 h: {last['pass']} pass, {last['nopass']} do not pass "
              f"({last['denied']} refused, {last['asked']} asked a person, {last['allowed']} allowed by the gate)")
        row = db.execute("SELECT AVG(ms), MAX(ms) FROM (SELECT ms FROM decisions ORDER BY id DESC LIMIT 500)").fetchone()
        if row and row[0] is not None:
            print(f"  time inside the hook (last 500 calls): mean {row[0]:.1f} ms, worst {row[1]:.1f} ms")
    finally:
        db.close()
    print("  what the gate does not see:")
    print("    - what a command does once it runs: it reads the line an agent asks to run (`npm test`), not the script")
    print("    - a shell line is recorded and passes unless it names the gate's own files or command; a line that")
    print("      builds those names piece by piece is not caught. For a team, pin the hook with Claude Code's")
    print("      managed settings so it cannot be removed from the user's settings.")
    print("    - tools of MCP servers are in the menu only by name: `splabs-gate tools` lists the ones seen")
    return 0


def cmd_log(args) -> int:
    db = L.connect()
    try:
        rows = db.execute("SELECT ts, tool, outcome, rule, reason, answered, args FROM decisions ORDER BY id DESC LIMIT ?",
                          (args.n,)).fetchall()
    finally:
        db.close()
    for ts, tool, outcome, rule, reason, answered, a in reversed(rows):
        what = ""
        try:
            d = json.loads(a or "{}")
            what = d.get("command") or d.get("path") or d.get("url") or ""
        except ValueError:
            pass
        mark = "pass " if outcome == "pass" else "STOP "
        tail = f"  [{rule}: {reason}]" if outcome != "pass" else ""
        ans = f" -> {answered}" if answered != "none" else ""
        print(f"{ts[:19]} {mark}{tool:<10} {str(what)[:80]}{ans}{tail}")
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
        print("In this mode Claude Code refuses the call, and the model reads that reason.")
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


def _not_in_menu(db) -> list[tuple[str, int]]:
    return db.execute("SELECT tool, COUNT(*) FROM decisions WHERE rule = 'menu' GROUP BY tool ORDER BY 2 DESC").fetchall()


def cmd_tools(args) -> int:
    base = L.home()
    if args.action == "add":
        if not args.name:
            print("usage: splabs-gate tools add NAME", file=sys.stderr)
            return 2
        if not confirmed_by_person(f"Add the tool {args.name} to the menu (calls to it will pass)"):
            return 1
        path = base / "tables" / L.read_config(base)["tables"].get("claude-code", L.TABLE_FILE)
        table = json.loads(path.read_text(encoding="utf-8"))
        table["doors"].setdefault(args.name, {"form": {"arguments": "object"}})
        table["version"] = int(table.get("version", 0)) + 1
        L._atomic_write(path, json.dumps(table, indent=1, sort_keys=True) + "\n")
        print(f"{args.name} is in the menu (table version {table['version']}).")
        return 0
    db = L.connect(base)
    try:
        rows = _not_in_menu(db)
    finally:
        db.close()
    if not rows:
        print("Every tool seen so far is in the menu.")
    for tool, n in rows:
        print(f"{n:6d}  {tool}")
    if rows:
        print("Add one with: splabs-gate tools add NAME   (in your own terminal)")
    return 0


def cmd_uninstall(args) -> int:
    if not confirmed_by_person("Remove the gate's hook from Claude Code"):
        return 1
    done = unwire_claude_code(claude_settings_path(), L.home() / "backups")
    print("Removed the hook from Claude Code's settings." if done else "The hook was not in Claude Code's settings.")
    print(f"Your log, tables and backups stay in {L.home()}; delete the folder to remove them.")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="splabs-gate", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="set up ~/.splabs-gate and wire the agents found")
    s.add_argument("--mode", choices=L.MODES, default="shadow")
    s.add_argument("--claude-code", dest="force_claude_code", action="store_true", help="wire Claude Code even if ~/.claude is missing")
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
    s.set_defaults(fn=cmd_tools)
    sub.add_parser("uninstall", help="remove the gate's hook from Claude Code").set_defaults(fn=cmd_uninstall)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
