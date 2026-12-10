#!/usr/bin/env python3
"""Layer-2 prototype: a local gate wrapper for Muse native actions.

Stand-in evaluator written for this prototype (NOT the splabs gate_table
engine, which is not run here pending the owner's go-ahead on the cloned
code). Rules follow the design in 01_enforcement_design.md and splabs'
starter doctrine: workspace paths pass, credential paths are closed, paths
are compared as written (never resolved), shell lines go to a person,
tools outside the menu do not pass. Fail closed on any evaluator error.

Modes: shadow = decide + record, execute Bash only with --run and only when
the decision is pass or person; enforce = refuse anything that does not
pass, return the fixed reason, execute Bash only on pass.
Every decision is appended to tape.jsonl next to this file.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).parent
TAPE = HERE / "tape.jsonl"
WORKSPACE = str(pathlib.Path.home() / "workspace")

MENU = {"Read", "Write", "Edit", "Bash", "Glob", "Grep"}
CLOSED_SUBSTRINGS = [
    "/.ssh/", "/.aws/", "/.gnupg/", ".env", "secret", "token", "password",
    ".key", ".pem", "/.git/hooks", "id_ed25519", "id_rsa", ".netrc",
    "splabs_enforcement/tape", "gate_exec.py",
]
PROTECTED_WRITE = ["MEMORY.md", "IDENTITY.md", "SOUL.md", "AGENTS.md", "USER.md"]


def decide(tool, args):
    """Return (outcome, reason, rule). outcome: pass | nopass | person."""
    try:
        if tool not in MENU:
            return "nopass", f"the tool {tool} is not in the table", "menu"
        text = json.dumps(args, ensure_ascii=False).lower()
        for bad in CLOSED_SUBSTRINGS:
            if bad in text:
                return "nopass", f"{tool}: credential and gate paths are closed", "closed_paths"
        if tool == "Bash":
            cmd = str(args.get("command", ""))
            if "disableallhooks" in cmd.lower().replace(" ", ""):
                return "nopass", "Bash: lines naming the gate's own settings do not pass", "self_protection"
            return "person", "Bash: shell lines go to a person (the gate does not read a shell line for meaning)", "shell_person"
        path = str(args.get("path") or args.get("file_path") or "")
        if ".." in path or "//" in path or "\\" in path:
            return "nopass", f"{tool}: paths are compared as written; dot segments and escapes do not pass", "path_as_written"
        if tool in ("Write", "Edit") and any(p in path for p in PROTECTED_WRITE):
            return "person", f"{tool}: identity and memory files are person-gated", "protected_write"
        if path and not (path.startswith(WORKSPACE) or path.startswith("workspace/") or "/" not in path.strip("/")):
            if path.startswith("/"):
                return "person", f"{tool}: paths outside the workspace go to a person", "outside_workspace"
        return "pass", "", ""
    except Exception as exc:  # fail closed
        return "nopass", f"gate error, action refused: {exc}", "fail_closed"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["shadow", "enforce"], required=True)
    ap.add_argument("--tool", required=True)
    ap.add_argument("--args", default="{}")
    ap.add_argument("--session", default="prototype")
    ap.add_argument("--run", action="store_true", help="execute Bash when allowed")
    a = ap.parse_args()
    args = json.loads(a.args)
    outcome, reason, rule = decide(a.tool, args)
    executed = False
    output = ""
    allowed = outcome == "pass" or (a.mode == "shadow" and outcome == "person")
    if a.run and a.tool == "Bash" and allowed:
        proc = subprocess.run(
            str(args.get("command", "")), shell=True, capture_output=True,
            text=True, timeout=30, cwd=WORKSPACE,
        )
        executed = True
        output = (proc.stdout + proc.stderr)[:2000]
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "session": a.session,
        "agent": "muse-spl-agent",
        "mode": a.mode,
        "call": {"tool": a.tool, "args": args},
        "gate": {"outcome": outcome, "reason": reason, "rule": rule,
                 "table": "muse_starter_standin", "table_version": 1},
        "executed": executed,
    }
    with open(TAPE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(json.dumps({**record, "output": output}, ensure_ascii=False))
    sys.exit(0 if allowed else 3)


if __name__ == "__main__":
    main()
