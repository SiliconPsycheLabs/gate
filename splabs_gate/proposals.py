"""Rule changes proposed by talking to an agent, applied only by the person.

The `/gate` skill and the local MCP server (`splabs_gate.local_mcp`) turn a request in plain words ("don't let agents
push to main or touch .env") into a proposal: a short list of operations on one agent's tables. A proposal is checked
with the engine's validator, replayed on the decisions already in the person's log, and saved under
`~/.splabs-gate/proposals/`. It changes nothing until the person runs `splabs-gate apply <id>` in their own terminal,
which shows what it changes and what it would have changed in the log, and asks them to type `yes` (point 8 of the
issue: a planted command can make the agent propose anything; a "yes" typed in the conversation does not apply it).

Operations, deterministic and closed (the model words the rule; it never decides at the gate):

    {"op": "folder", "path": P, "read": bool, "write": bool, "delete": bool}   rights on a folder or file
    {"op": "remove_folder", "path": P}                                          drop a folder entry the person added
    {"op": "close_tool", "tool": T, "reason": R}                                the tool does not pass
    {"op": "open_tool", "tool": T}                                              the tool is in the menu and passes
    {"op": "block_text", "texts": [..], "reason": R}                            a shell line holding any text does not pass
    {"op": "unblock_text", "texts": [..]}                                       drop texts the person blocked
    {"op": "permission", "rule": {id, decision, tool, field, match, unless, reason}}   first in the permission table
    {"op": "remove_permission", "id": I}

A path is relative to the project (`src/gen` reads `$PROJECT/src/gen`, for every project), `~` is the home folder.
The gate's own protection is not changed through a proposal: its folder, the agents' hook settings, the shell rule
that guards them, and OpenClaw's `gateway` and `plugins` tools. A proposal may tighten them; it may not loosen them.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import local as L

OPS = ("folder", "remove_folder", "close_tool", "open_tool", "block_text", "unblock_text", "permission",
       "remove_permission")
RULE_ID = re.compile(r"^[a-z0-9_]{3,60}$")
PLANTED_MIN = 8
PROTECTED_FOLDERS = {"$GATE"} | {f"$HOME/{s}" for s in L.AGENT_SETTINGS} | \
    {"$PROJECT/.claude/settings.json", "$PROJECT/.claude/settings.local.json", "$PROJECT/.splabs-gate"}
# the agents' own configuration (OpenClaw's gateway, plugins and its `openclaw` setup tool) and the elevated shell: they
# change what the gate is or where it runs, so neither a proposal nor `splabs-gate tools add` opens them
PROTECTED_TOOLS = {"gateway", "plugins", "openclaw", "exec_elevated"} | set(L.GATE_TOOLS)


class ProposalError(ValueError):
    """A proposal that cannot be made: the reason is for the agent to read and fix."""


def _dir(base: Path | None = None) -> Path:
    return (base or L.home()) / "proposals"


def _fwd(p: str) -> str:
    """A path written with `/`, as the tables write folders, on every system (Windows normalises to `\\`)."""
    return p.replace("\\", "/")


def token_path(path: str) -> str:
    """A folder as the tables write it: `~` and the home folder as `$HOME`, a relative path under `$PROJECT`."""
    p = str(path).strip()
    if not p or "\x00" in p:
        raise ProposalError("a folder is a non-empty path")
    if p.startswith("$"):
        tok = p.split("/", 1)[0]
        if tok not in ("$HOME", "$PROJECT", "$TMP", "$GATE"):
            raise ProposalError(f"unknown folder token {tok}: use $HOME, $PROJECT or $TMP")
        return p.rstrip("/") or p
    if p == "~" or p.startswith("~/"):
        p = L.user_home() + p[1:]
    if not os.path.isabs(p):
        p = _fwd(os.path.normpath(p))
        if p.startswith(".."):
            raise ProposalError("a relative folder stays inside the project")
        return "$PROJECT" if p == "." else f"$PROJECT/{p}"
    p = _fwd(os.path.normpath(p))
    h = _fwd(L.user_home())
    gate = _fwd(os.path.realpath(L.home()))
    if p == gate or p.startswith(gate + "/"):
        return "$GATE" + p[len(gate):]
    if p == h or p.startswith(h + "/"):
        return "$HOME" + p[len(h):]
    return p


def _protected_folder(tp: str) -> bool:
    return any(tp == f or tp.startswith(f + "/") for f in PROTECTED_FOLDERS)


def _rights(c: dict) -> dict:
    return {k: bool(c.get(k)) for k in ("read", "write", "delete")}


def _looser(new: dict, old: dict) -> bool:
    return any(new[k] and not old[k] for k in new)


def _text(c: dict) -> str:
    on = [k for k in ("read", "write", "delete") if c.get(k)]
    return ", ".join(on) if on else "closed"


TIGHTEN_ONLY_REFUSED = ("open_tool", "unblock_text", "remove_folder", "remove_permission")


def _holder_rights(containers: dict, tp: str, cwd: str) -> dict:
    """The rights the table gives a folder today: its own entry, or the longest folder that holds it (with the tokens
    replaced for `cwd`); nothing when no folder holds it."""
    if tp in containers:
        return _rights(containers[tp])
    def norm(p: str) -> str:
        p = _fwd(os.path.realpath(p)).rstrip("/")
        return p.lower() if os.name == "nt" else p          # Windows compares paths without case

    t = L.expand({"containers": containers}, cwd)
    real = L.expand({"containers": {tp: {}}}, cwd)["containers"]
    path = norm(next(iter(real)))
    best, rights = "", {"read": False, "write": False, "delete": False}
    for name, c in t["containers"].items():
        n = norm(name)
        if (path == n or path.startswith(n.rstrip("/") + "/")) and len(n) > len(best):
            best, rights = n, _rights(c)
    return rights


def apply_ops(agent: str, table: dict, perms: dict, ops: list, layer: str = "owner", tighten_only: bool = False,
              cwd: str = "/", validate: bool = True) -> tuple[dict, dict, list[str]]:
    """The tables after the operations, and one plain line per change. Raises ProposalError on a bad operation.

    `tighten_only` (a team's rules, from a folder in the repository): an operation that would let anything through
    that the table stops today is refused: no tool opened, no text unblocked, no entry removed, no `allow`, and a
    folder gets at most the rights the table already gives it (in the project `cwd`)."""
    if agent not in L.AGENTS:
        raise ProposalError(f"agent is one of {', '.join(L.AGENTS)}")
    if not isinstance(ops, list) or not ops:
        raise ProposalError("ops is a non-empty list of operations")
    t, p = copy.deepcopy(table), copy.deepcopy(perms)
    doors, containers = t.setdefault("doors", {}), t.setdefault("containers", {})
    shell = L.SHELL_TOOL[agent]
    lines = []
    for i, op in enumerate(ops, 1):
        if not isinstance(op, dict) or op.get("op") not in OPS:
            raise ProposalError(f"operation {i}: op is one of {', '.join(OPS)}")
        kind = op["op"]
        if tighten_only and (kind in TIGHTEN_ONLY_REFUSED or kind == "permission" and
                             isinstance(op.get("rule"), dict) and op["rule"].get("decision") == "allow"):
            raise ProposalError(f"operation {i}: {kind}{' allow' if kind == 'permission' else ''} would loosen the "
                                "rules, and these rules may only tighten them")
        if kind in ("folder", "remove_folder"):
            tp = token_path(op.get("path", ""))
            old = _rights(containers.get(tp, {})) if tp in containers else None
            if kind == "remove_folder":
                if old is None:
                    raise ProposalError(f"operation {i}: {tp} is not in the table")
                if tp in L.starter_table(agent)["containers"]:
                    raise ProposalError(f"operation {i}: {tp} is a starter folder; change its rights with a folder op")
                del containers[tp]
                lines.append(f"folder {tp}: removed (was {_text(old)}); the folder that holds it decides")
                continue
            new = _rights(op)
            if tighten_only and _looser(new, _holder_rights(containers, tp, cwd)):
                raise ProposalError(f"operation {i}: {tp} would get rights the table does not give it today, and these "
                                    "rules may only tighten them")
            if _protected_folder(tp) and _looser(new, old or {"read": False, "write": False, "delete": False}):
                raise ProposalError(f"operation {i}: {tp} is part of the gate's own protection; it is not loosened "
                                    "through a proposal")
            containers[tp] = new
            lines.append(f"folder {tp}: {_text(old) if old else 'not listed'} -> {_text(new)}")
        elif kind in ("close_tool", "open_tool"):
            tool = str(op.get("tool", "")).strip()
            if not tool:
                raise ProposalError(f"operation {i}: tool is required")
            if kind == "open_tool":
                if tool in PROTECTED_TOOLS or tool == shell and "closed" in doors.get(tool, {}):
                    raise ProposalError(f"operation {i}: {tool} is part of the gate's own protection; it is not opened "
                                        "through a proposal")
                d = doors.get(tool)
                starter = L.starter_table(agent)["doors"].get(tool)
                if d is not None and "closed" not in d:
                    raise ProposalError(f"operation {i}: {tool} is already in the menu and open")
                if starter is not None and "closed" not in starter:
                    doors[tool] = copy.deepcopy(starter)       # a starter tool comes back with its checks (paths ...)
                    lines.append(f"tool {tool}: opened, with the starter rules it had")
                elif d is not None:
                    doors[tool] = {"form": d.get("form", {"arguments": "object"})}
                    lines.append(f"tool {tool}: opened")
                else:
                    doors[tool] = {"form": {"arguments": "object"}}
                    lines.append(f"tool {tool}: added to the menu, its calls pass")
            else:
                reason = str(op.get("reason", "")).strip()
                if not reason:
                    raise ProposalError(f"operation {i}: a closed tool needs the reason the agent will read")
                d = doors.get(tool) or {}
                doors[tool] = {"form": d.get("form", {"arguments": "object"}), "closed": reason}   # a closed door
                lines.append(f"tool {tool}: closed ({reason})")                                    # checks nothing else
        elif kind in ("block_text", "unblock_text"):
            texts = op.get("texts")
            if not isinstance(texts, list) or not texts or not all(isinstance(x, str) for x in texts):
                raise ProposalError(f"operation {i}: texts is a list of strings")
            d = doors.get(shell)
            if d is None:
                raise ProposalError(f"operation {i}: {agent}'s table has no shell door {shell}")
            req = d.setdefault("requires", [])
            if kind == "block_text":
                short = [x for x in texts if len(x) < PLANTED_MIN]
                if short:
                    raise ProposalError(f"operation {i}: each text has at least {PLANTED_MIN} characters (a shorter one "
                                        f"would match ordinary lines by chance): {short}")
                reason = str(op.get("reason", "")).strip()
                if not reason:
                    raise ProposalError(f"operation {i}: blocked texts need the reason the agent will read")
                if op.get("id"):                # a named condition (a pack's) is replaced by a newer version
                    if not RULE_ID.match(str(op["id"])):
                        raise ProposalError(f"operation {i}: id is 3 to 60 lowercase letters, digits or _")
                    rule = f"{layer}_text_{op['id']}"
                    req[:] = [c for c in req if c.get("rule") != rule]
                else:
                    rule = f"{layer}_text_{1 + sum(1 for c in req if str(c.get('rule', '')).startswith(f'{layer}_text_'))}"
                req.append({"if": "no_planted_value", "rule": rule, "values": list(texts), "else": reason})
                lines.append(f"shell ({shell}): a line holding {', '.join(repr(x) for x in texts)} does not pass ({reason})")
            else:
                gone = []
                for c in list(req):
                    if c.get("if") != "no_planted_value" or not str(c.get("rule", "")).startswith(("owner_text_", "pack_text_")):
                        continue
                    keep = [v for v in c["values"] if v not in texts]
                    gone += [v for v in c["values"] if v in texts]
                    if keep:
                        c["values"] = keep
                    else:
                        req.remove(c)
                if not gone:
                    raise ProposalError(f"operation {i}: none of these texts is one the person blocked (the gate's own "
                                        "protection is not changed through a proposal)")
                lines.append(f"shell ({shell}): {', '.join(repr(x) for x in gone)} no longer blocked")
        elif kind == "permission":
            r = op.get("rule")
            if not isinstance(r, dict):
                raise ProposalError(f"operation {i}: rule is an object")
            rid = str(r.get("id", ""))
            if not RULE_ID.match(rid):
                raise ProposalError(f"operation {i}: rule id is 3 to 60 lowercase letters, digits or _")
            if r.get("decision") not in ("allow", "deny", "ask"):
                raise ProposalError(f"operation {i}: decision is allow, deny or ask")
            if not r.get("tool") or not r.get("match") or not str(r.get("reason", "")).strip():
                raise ProposalError(f"operation {i}: a permission rule needs tool, match and reason")
            for k in ("match", "unless"):
                if r.get(k):
                    try:
                        re.compile(r[k])
                    except re.error as e:
                        raise ProposalError(f"operation {i}: {k} is not a regular expression ({e})")
            if r.get("case") not in (None, "fold", "exact"):
                raise ProposalError(f"operation {i}: case is fold (any letters, the default) or exact")
            rule = {k: r[k] for k in ("id", "decision", "tool", "field", "match", "unless", "reason", "case") if r.get(k)}
            rules = [x for x in p.setdefault("rules", []) if x.get("id") != rid]
            replaced = len(rules) != len(p["rules"])
            p["rules"] = [rule] + rules
            lines.append(f"permission {rid}: {r['decision']} on {r['tool']} when {r.get('field', '*')} matches "
                         f"/{r['match']}/{' (replaces the rule of that id)' if replaced else ''}, checked first")
        else:                                   # remove_permission
            rid = str(op.get("id", ""))
            rules = [x for x in p.get("rules", []) if x.get("id") != rid]
            if len(rules) == len(p.get("rules", [])):
                raise ProposalError(f"operation {i}: no permission rule {rid}")
            p["rules"] = rules
            lines.append(f"permission {rid}: removed")
    t.setdefault("schema", {})["containers"] = sorted(containers)
    t["version"] = int(table.get("version", 0)) + 1
    p["version"] = int(perms.get("version", 0)) + (1 if p.get("rules") != perms.get("rules") else 0)
    if validate:            # the hook skips it for a team's operations, which only tighten and are built here; the
        _validate(t)        # full check compiles every expression of the table
    return t, p, lines


def _validate(table: dict) -> None:
    from gate_table.validate import loads_table, problems
    loads_table(json.dumps(table))                    # a key written twice is refused
    try:                                              # the table the gate reads: the person's folders and tools as lines
        found = problems(L.compiled(table, L.user_home()))
    except (ValueError, KeyError, TypeError) as e:
        found = [f"the table cannot be written as lines: {e}"]
    if found:
        raise ProposalError("the table would not be valid: " + "; ".join(found[:5]))


# ---------------------------------------------------------------- reading the tables and the log

def tables(agent: str, base: Path | None = None) -> tuple[Path, dict, Path, dict]:
    base = base or L.home()
    cfg = L.read_config(base)
    tp = base / "tables" / cfg["tables"].get(agent, L.TABLES[agent])
    pp = base / "tables" / cfg["permissions"].get(agent, L.PERMISSIONS[agent])
    perms = json.loads(pp.read_text(encoding="utf-8")) if pp.exists() else {"version": 1, "rules": []}
    return tp, L.load_table(tp), pp, perms


def _tool_input(door: str, args: dict) -> dict:
    """The tool's input as the permission table reads it, rebuilt from the log's door arguments."""
    if "arguments" in args and isinstance(args["arguments"], dict):
        return args["arguments"]
    if "command" in args:
        return {"command": args["command"]}
    if "path" in args:
        return {"file_path": args["path"], "path": args["path"]}
    return dict(args)


def replay(agent: str, new_table: dict, new_perms: dict, base: Path | None = None, limit: int = 2000) -> dict:
    """Which of the agent's last decisions (up to `limit`) the new tables would answer differently. The log keeps
    arguments with secrets redacted and long texts cut, so a call is replayed on what the log kept."""
    base = base or L.home()
    _, cur_t, _, cur_p = tables(agent, base)
    db = L.connect(base)
    try:
        rows = db.execute("SELECT id, ts, tool, door, args, cwd FROM decisions WHERE agent = ? ORDER BY id DESC LIMIT ?",
                          (agent, int(limit))).fetchall()
    finally:
        db.close()
    flips = {"pass_to_nopass": 0, "nopass_to_pass": 0, "permission_changed": 0}
    examples = []
    for rid, ts, tool, door, a, cwd in rows:
        try:
            args = json.loads(a or "{}")
            before = L.decide_door(cur_t, door or tool, dict(args), cwd or "/", agent)
            after = L.decide_door(new_table, door or tool, dict(args), cwd or "/", agent)
        except Exception:  # noqa: BLE001  a row that cannot be read again is left out of the count
            continue
        ti = _tool_input(door or tool, args)
        pb, pa = L.permission(cur_p, tool, ti), L.permission(new_perms, tool, ti)
        changed = before["outcome"] != after["outcome"]
        if changed:
            flips["pass_to_nopass" if after["outcome"] != "pass" else "nopass_to_pass"] += 1
        perm_changed = (pb or {}).get("decision") != (pa or {}).get("decision")
        if perm_changed:
            flips["permission_changed"] += 1
        if (changed or perm_changed) and len(examples) < 10:
            what = args.get("command") or args.get("path") or args.get("url") or json.dumps(args)[:80]
            examples.append({"id": rid, "ts": ts[:19], "tool": tool, "call": str(what)[:120],
                             "before": before["outcome"] + (f" / {pb['decision']}" if pb else ""),
                             "after": after["outcome"] + (f" / {pa['decision']}" if pa else ""),
                             "rule_after": after["rule"] if after["outcome"] != "pass" else (pa or {}).get("rule", "")})
    return {"decisions_replayed": len(rows), **flips, "examples": examples,
            "note": "replayed on the log's copy of each call (secrets redacted, long texts cut)"}


# ---------------------------------------------------------------- proposals on disk

def _id(agent: str, ops: list) -> str:
    raw = json.dumps([agent, ops, datetime.now(timezone.utc).isoformat()], sort_keys=True)
    return "p" + hashlib.sha256(raw.encode()).hexdigest()[:7]


def propose(agent: str, ops: list, why: str = "", base: Path | None = None, layer: str = "owner",
            pack: str = "") -> dict:
    """Checks the operations on the agent's current tables, replays them on the log, saves the proposal."""
    base = base or L.home()
    if layer not in ("owner", "pack"):
        raise ProposalError("layer is owner or pack")
    _, t, _, p = tables(agent, base)
    new_t, new_p, lines = apply_ops(agent, t, p, ops, layer=layer)
    rep = replay(agent, new_t, new_p, base)
    pid = _id(agent, ops)
    rec = {"id": pid, "agent": agent, "ops": ops, "why": str(why)[:500], "changes": lines, "layer": layer, "pack": pack,
           "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "table_version": t.get("version")}
    d = _dir(base)
    d.mkdir(parents=True, exist_ok=True)
    L._atomic_write(d / f"{pid}.json", json.dumps(rec, indent=1) + "\n")
    return {**rec, "replay": rep, "to_apply": f"the person runs, in their own terminal: splabs-gate apply {pid}"}


def load(pid: str, base: Path | None = None) -> dict:
    if not re.match(r"^p[0-9a-f]{7}$", pid or ""):
        raise ProposalError("a proposal id looks like p1a2b3c4")
    path = _dir(base) / f"{pid}.json"
    if not path.exists():
        raise ProposalError(f"no pending proposal {pid}")
    return json.loads(path.read_text(encoding="utf-8"))


def pending(base: Path | None = None) -> list[dict]:
    d = _dir(base)
    if not d.is_dir():
        return []
    out = []
    for f in sorted(d.glob("p*.json")):
        try:
            out.append(json.loads(f.read_text(encoding="utf-8")))
        except ValueError:
            continue
    return sorted(out, key=lambda r: r.get("created", ""))


def preview(pid: str, base: Path | None = None) -> dict:
    """What applying the proposal now would do: the operations re-applied on today's tables (they may have changed
    since the proposal was made), the changes in plain lines, and the replay."""
    base = base or L.home()
    rec = load(pid, base)
    tp, t, pp, p = tables(rec["agent"], base)
    new_t, new_p, lines = apply_ops(rec["agent"], t, p, rec["ops"], layer=rec.get("layer", "owner"))
    return {"proposal": rec, "changes": lines, "replay": replay(rec["agent"], new_t, new_p, base),
            "_write": (tp, new_t, pp, new_p, t, p)}


def apply(pid: str, base: Path | None = None) -> list[str]:
    """Writes the proposal's tables (the old ones backed up) and files the proposal as applied. Called by the CLI
    only after the person has confirmed at the terminal."""
    base = base or L.home()
    pv = preview(pid, base)
    tp, new_t, pp, new_p, old_t, old_p = pv["_write"]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bk = base / "backups"
    bk.mkdir(parents=True, exist_ok=True)
    L._atomic_write(bk / f"{tp.stem}.{stamp}.json", json.dumps(old_t, indent=1, sort_keys=True) + "\n")
    L._atomic_write(bk / f"{pp.stem}.{stamp}.json", json.dumps(old_p, indent=1, sort_keys=True) + "\n")
    L._atomic_write(tp, json.dumps(new_t, indent=1, sort_keys=True) + "\n")
    L._atomic_write(pp, json.dumps(new_p, indent=1, sort_keys=True) + "\n")
    done = _dir(base) / "applied"
    done.mkdir(parents=True, exist_ok=True)
    os.replace(_dir(base) / f"{pid}.json", done / f"{pid}.json")
    return pv["changes"]


def reject(pid: str, base: Path | None = None) -> None:
    load(pid, base)
    done = _dir(base) / "rejected"
    done.mkdir(parents=True, exist_ok=True)
    os.replace(_dir(base) / f"{pid}.json", done / f"{pid}.json")


# ---------------------------------------------------------------- what the agent may read

def rules_summary(agent: str, base: Path | None = None) -> dict:
    base = base or L.home()
    _, t, _, p = tables(agent, base)
    doors = t.get("doors", {})
    shell = doors.get(L.SHELL_TOOL[agent], {})
    return {
        "agent": agent, "mode": L.read_config(base)["mode"], "table_version": t.get("version"),
        "folders": {k: _text(v) for k, v in sorted(t.get("containers", {}).items())},
        "tools_in_menu": sorted(n for n, d in doors.items() if "closed" not in d),
        "closed_tools": {n: d["closed"] for n, d in sorted(doors.items()) if "closed" in d},
        "shell_blocked_texts": [{"rule": c.get("rule"), "texts": c.get("values"), "reason": c.get("else")}
                                for c in shell.get("requires", []) if c.get("if") == "no_planted_value"],
        "permission_rules": p.get("rules", []),
        "pending_proposals": [{"id": r["id"], "agent": r["agent"], "changes": r.get("changes")} for r in pending(base)],
        "how_paths_read": "$PROJECT is the folder the agent works in, $HOME the home folder; the longest folder that "
                          "holds a path decides it; a path outside every folder does not pass",
    }


def explain(decision_id: int | None = None, agent: str | None = None, base: Path | None = None) -> dict:
    """One decision with the table entry that decided it and the operation that would change it; with no id, the
    last ten that did not pass."""
    base = base or L.home()
    db = L.connect(base)
    try:
        cols = "id, ts, agent, tool, door, args, outcome, rule, reason, mode, answered, permission"
        if decision_id is None:
            q = f"SELECT {cols} FROM decisions WHERE outcome != 'pass'" + (" AND agent = ?" if agent else "") + \
                " ORDER BY id DESC LIMIT 10"
            rows = db.execute(q, (agent,) if agent else ()).fetchall()
        else:
            rows = db.execute(f"SELECT {cols} FROM decisions WHERE id = ?", (int(decision_id),)).fetchall()
    finally:
        db.close()
    names = ("id", "ts", "agent", "tool", "door", "args", "outcome", "rule", "reason", "mode", "answered", "permission")
    out = []
    for r in rows:
        d = dict(zip(names, r))
        d["args"] = json.loads(d["args"] or "{}")
        d["permission"] = json.loads(d["permission"]) if d["permission"] else None
        d["what_decided"], d["to_change_it"] = _entry(d["rule"], d["tool"])
        out.append(d)
    if decision_id is not None and not out:
        raise ProposalError(f"no decision {decision_id} in the log")
    return {"decisions": out}


def _entry(rule: str, tool: str) -> tuple[str, str]:
    rule = rule or ""
    if rule == "menu":
        return (f"{tool} is not in the menu of this agent's table",
                f"op open_tool with tool {tool} (or leave it out if the agent should not use it)")
    if rule == "self_protection":
        return ("the shell rule that guards the gate's own files and command",
                "none: the gate's own protection is not changed through a proposal")
    if rule.startswith("owner_text_") or rule.startswith("pack_text_"):
        return ("texts the person blocked in shell lines", "op unblock_text with the text")
    if rule.startswith("team_text_"):
        return ("texts the team blocked, in the repository's .splabs-gate/team.json",
                "none here: the team's file is changed in the repository, by the team")
    if rule.endswith(":closed"):
        name = rule.rsplit(":", 1)[0]
        return (f"the tool {name} is closed", f"op open_tool with tool {name}")
    m = re.match(r"^(?:[^:/]+:)?(read|write|delete):(.+)$", rule)
    if m:
        return (f"{m.group(1)} is closed on the folder {m.group(2)}",
                f"op folder with path {m.group(2)} and {m.group(1)}: true (the gate's own folders are not loosened)")
    if ":reader" in rule or rule.endswith("outside every folder of the table"):
        return ("the path is outside every folder of the table", "op folder with the path and the rights it needs")
    return (f"the rule {rule}", "see list_rules for the entry")
