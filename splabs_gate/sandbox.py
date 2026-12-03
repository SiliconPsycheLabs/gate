"""The folder rules of the local gate, held by the operating system for every program a shell line starts.

The gate reads a shell line before it runs (`splabs_gate.local`, the shell reader), and refuses a line that reaches a
closed folder. What a line runs (a script, `npm test`, `make`) opens files the line does not name, and no reading of the
line can see them. Claude Code has its own sandbox for its shell (bubblewrap on Linux and WSL2, Seatbelt on macOS),
configured in `~/.claude/settings.json` under `sandbox.filesystem` (code.claude.com/docs/en/sandboxing, read
2026-12-03). `splabs-gate sandbox on` writes the gate's folders there:

  a closed folder (no rights: the credentials, the gate's own folder)     denyRead and denyWrite
  a folder that can be read and not written (the agents' settings, ...)   denyWrite
  a folder that can be written outside the project and the temp folder    allowWrite

with `enabled`, `failIfUnavailable` (Claude Code does not start when the sandbox cannot run, so the folders never hold
on paper only) and `allowUnsandboxedCommands: false` (no retry outside the sandbox; the Bash tool's
`dangerouslyDisableSandbox` is ignored). The gate does not change any action to do this: the sandbox is the person's
own Claude Code setting, written by the person's command, from the same tables.

What it does not carry: the folders inside the project (`$PROJECT/...`), since a user-level setting names no project
(Claude Code's sandbox already keeps `.git/hooks`, `.git/config` and its own settings in the working folder from being
written); a broad folder that holds a writable one (`$HOME`, read only, holds the project). Those stay with the gate's
reading of the line. Turning the sandbox on also sends the shell's network through Claude Code's proxy, which asks the
person for each new host in the default permission mode.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import local as L

KEYS = ("denyRead", "denyWrite", "allowWrite")
RECORD = "sandbox.json"          # what `on` added, so `off` removes exactly that


def _as_setting(name: str, home: str) -> str | None:
    """A folder of the table as Claude Code's sandbox names it: `~/...` for the home folder, absolute otherwise. None
    for a folder of the project, which a user-level setting cannot name."""
    if name == "$PROJECT" or name.startswith("$PROJECT/"):
        return None
    if name == "$TMP" or name.startswith("$TMP/"):
        return None                                   # the temp folder is writable in the sandbox already
    if name == "$GATE" or name.startswith("$GATE/"):
        name = str(L.home()) + name[len("$GATE"):]
    if name == "$HOME" or name.startswith("$HOME/"):
        return "~" + name[len("$HOME"):]
    name = os.path.expanduser(name)
    if name.startswith(home + "/") or name == home:
        return "~" + name[len(home):]
    return name if name.startswith("/") else None


def compile_table(table: dict) -> dict:
    """`{"denyRead": [...], "denyWrite": [...], "allowWrite": [...], "left_out": [...]}` from a local table's folders.
    Deterministic: the same table gives the same lists."""
    home = L.user_home()
    named = {}
    left_out = []
    for name, rights in sorted((table.get("containers") or {}).items()):
        s = _as_setting(name, home)
        if s is None:
            left_out.append(name)
            continue
        named[s] = rights or {}

    def holds_writable(folder: str) -> bool:
        """A folder that holds the project or another writable folder: denying it would deny those too."""
        if folder in ("~", "/") or folder == "~/":
            return True
        return any(o != folder and o.startswith(folder.rstrip("/") + "/") and (r.get("write") or r.get("delete"))
                   for o, r in named.items())

    out = {k: [] for k in KEYS}
    for s, r in sorted(named.items()):
        reads, writes = bool(r.get("read")), bool(r.get("write") or r.get("delete"))
        if not reads and not writes:
            if holds_writable(s):
                left_out.append(s)
                continue
            out["denyRead"].append(s)
            out["denyWrite"].append(s)
        elif not writes:
            if holds_writable(s):
                left_out.append(s)
                continue
            out["denyWrite"].append(s)
        else:
            out["allowWrite"].append(s)
    out["left_out"] = sorted(set(left_out))
    return out


def _settings_path() -> Path:
    from .cli import claude_settings_path
    return claude_settings_path()


def turn_on(base: Path | None = None) -> dict:
    """Writes the folders into Claude Code's sandbox settings and records what was added. Returns the compiled lists."""
    base = base or L.home()
    from .cli import _backup, _read_json
    cfg = L.read_config(base)
    table = L.load_table(base / "tables" / cfg["tables"].get("claude-code", L.TABLES["claude-code"]))
    lists = compile_table(table)
    path = _settings_path()
    data = _read_json(path)
    _backup(path, base / "backups", "claude-code-sandbox")
    sb = data.setdefault("sandbox", {})
    before = {k: list((sb.get("filesystem") or {}).get(k) or []) for k in KEYS}
    fs = sb.setdefault("filesystem", {})
    added = {}
    for k in KEYS:
        cur = list(fs.get(k) or [])
        new = [x for x in lists[k] if x not in cur]
        fs[k] = cur + new
        added[k] = new
    flags_before = {k: sb.get(k) for k in ("enabled", "failIfUnavailable", "allowUnsandboxedCommands")}
    sb.update(enabled=True, failIfUnavailable=True, allowUnsandboxedCommands=False)
    L._atomic_write(path, json.dumps(data, indent=2) + "\n")
    old = {}
    try:
        old = json.loads((base / RECORD).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    rec = {"added": {k: sorted(set((old.get("added") or {}).get(k, [])) | set(added[k])) for k in KEYS},
           "flags_before": old.get("flags_before") or flags_before, "settings": str(path),
           "before": old.get("before") or before}
    L._atomic_write(base / RECORD, json.dumps(rec, indent=1, sort_keys=True) + "\n")
    L.write_config(base=base, sandbox=True)
    return lists


def turn_off(base: Path | None = None) -> bool:
    """Removes what `turn_on` added and puts the three switches back as they were. False when nothing was added."""
    base = base or L.home()
    from .cli import _backup, _read_json
    try:
        rec = json.loads((base / RECORD).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        L.write_config(base=base, sandbox=False)
        return False
    path = Path(rec.get("settings") or _settings_path())
    data = _read_json(path)
    _backup(path, base / "backups", "claude-code-sandbox")
    sb = data.get("sandbox") or {}
    fs = sb.get("filesystem") or {}
    for k in KEYS:
        gone = set((rec.get("added") or {}).get(k, []))
        if k in fs:
            fs[k] = [x for x in fs[k] if x not in gone]
            if not fs[k]:
                del fs[k]
    if "filesystem" in sb and not sb["filesystem"]:
        del sb["filesystem"]
    for k, v in (rec.get("flags_before") or {}).items():
        if v is None:
            sb.pop(k, None)
        else:
            sb[k] = v
    if "sandbox" in data and not data["sandbox"]:
        del data["sandbox"]
    L._atomic_write(path, json.dumps(data, indent=2) + "\n")
    (base / RECORD).unlink()
    L.write_config(base=base, sandbox=False)
    return True


def is_on(base: Path | None = None) -> bool:
    """Whether the settings file still holds the sandbox `on` wrote (a person may have edited it since)."""
    try:
        data = json.loads(_settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    sb = data.get("sandbox") or {}
    return sb.get("enabled") is True and sb.get("failIfUnavailable") is True and sb.get("allowUnsandboxedCommands") is False
