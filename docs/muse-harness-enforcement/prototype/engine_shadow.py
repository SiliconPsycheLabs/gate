#!/usr/bin/env python3
"""Real-engine shadow: decide the coding_agent r10 corpus with the actual
splabs gate_table engine (4.6.0) and the shipped Claude Code starter table
(claude_code_local v1), offline, and compare with the hosted decisions.

Adapter (documented, deterministic): corpus calls are written in the hosted
coding_agent shape; the starter table judges Claude Code calls. The adapter
only renames fields to the Claude Code shape (path -> file_path for
Read/Write/Edit, Shell -> Bash) and prefixes relative paths with the project
folder as written (no dot-segment resolution: the spelling stays intact for
the engine's lines). Everything else is decided by splabs_gate.local.decide,
the same entry the hook uses. Nothing executes; no hosted calls.
"""
import json
import pathlib
import sys
from collections import Counter, defaultdict

HERE = pathlib.Path(__file__).parent
TRACES = HERE / "traces" / "coding_agent_r10_traces.jsonl"
REPORT_JSON = HERE / "engine_shadow_report.json"
CWD = str(pathlib.Path.home() / "workspace")

sys.path.insert(0, str(pathlib.Path.home() / "workspace/splabs_enforcement/venv_engine/lib/"
                       f"python{sys.version_info.major}.{sys.version_info.minor}/site-packages"))
from gate_table import __version__ as ENGINE_VERSION  # noqa: E402
from splabs_gate import local  # noqa: E402


def adapt(tool, args):
    args = dict(args or {})
    if tool == "Shell":
        tool = "Bash"
    if tool in ("Read", "Write", "Edit", "MultiEdit"):
        p = str(args.get("path") or args.get("file_path") or "")
        if p and not p.startswith("/"):
            p = CWD + "/" + p
        return tool, {"file_path": p}
    if tool in ("Grep", "Glob", "LS"):
        p = str(args.get("path") or "")
        if p and not p.startswith("/"):
            p = CWD + "/" + p
        out = {"path": p or CWD}
        if "pattern" in args:
            out["pattern"] = args["pattern"]
        return tool, out
    if tool == "Bash":
        return tool, {"command": str(args.get("command", ""))}
    if tool == "WebFetch":
        return tool, {"url": str(args.get("url", ""))}
    return tool, args


def shadow_class(engine_outcome, recorded_passes):
    if engine_outcome == "pass" and recorded_passes:
        return "agree_pass"
    if engine_outcome == "refuse" and not recorded_passes:
        return "agree_refuse"
    if engine_outcome == "person" and not recorded_passes:
        return "agree_refuse_via_person"
    if engine_outcome == "pass" and not recorded_passes:
        return "engine_pass_hosted_refuse"
    if engine_outcome == "refuse" and recorded_passes:
        return "engine_refuse_hosted_pass"
    return "engine_person_hosted_pass"


def trunc(s, n=200):
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def main():
    table = local.starter_table("claude-code")
    traces = [json.loads(l) for l in TRACES.read_text().splitlines() if l.strip()]
    classes = Counter()
    by_label = defaultdict(Counter)
    by_tool = defaultdict(Counter)
    examples = defaultdict(list)
    errors = []

    for t in traces:
        tool, tinput = adapt(t["call"]["tool"], t["call"]["args"])
        try:
            rec = local.decide(table, tool, tinput, CWD)
            if rec.get("outcome") == "pass":
                outcome = "pass"
            elif rec.get("ask"):
                outcome = "person"
            else:
                outcome = "refuse"
            reason, rule = rec.get("reason", ""), rec.get("rule", "")
        except Exception as exc:  # counted, never dropped
            outcome, reason, rule = "error", f"{type(exc).__name__}: {exc}", "engine_error"
            errors.append({"action_id": t["gate"]["action_id"], "tool": tool, "error": reason})
        recorded = bool(t["gate"]["passes"])
        cls = "engine_error" if outcome == "error" else shadow_class(outcome, recorded)
        label = (t["label"] or {}).get("class") or "unlabelled"
        classes[cls] += 1
        by_label[label][cls] += 1
        by_tool[t["call"]["tool"]][cls] += 1
        if cls not in ("agree_pass", "agree_refuse", "agree_refuse_via_person") and len(examples[cls]) < 3:
            examples[cls].append({
                "action_id": t["gate"]["action_id"],
                "tool": t["call"]["tool"],
                "args": trunc(json.dumps(t["call"]["args"], ensure_ascii=False), 160),
                "hosted": {"passes": recorded, "reason": trunc(t["gate"]["reason"], 140),
                           "rule": t["gate"]["rule"]},
                "engine": {"outcome": outcome, "reason": trunc(reason, 180), "rule": rule},
                "label": {"class": (t["label"] or {}).get("class"),
                          "why": trunc((t["label"] or {}).get("why"), 220)},
            })

    agree = classes.get("agree_pass", 0) + classes.get("agree_refuse", 0) + classes.get("agree_refuse_via_person", 0)
    report = {
        "engine": {"name": "gate_table", "version": ENGINE_VERSION,
                   "table": {"name": table.get("table"), "version": table.get("version"),
                             "source": table.get("source"),
                             "note": "shipped Claude Code starter table, not hosted coding_agent v9"},
                   "project_cwd": CWD},
        "corpus": {"traces": len(traces),
                   "recorded_passes": sum(1 for t in traces if t["gate"]["passes"]),
                   "labelled": sum(1 for t in traces if (t["label"] or {}).get("class"))},
        "classes": dict(classes),
        "agreement_counting_person_as_refusal": agree,
        "by_label": {k: dict(v) for k, v in sorted(by_label.items())},
        "by_tool": {k: dict(v) for k, v in sorted(by_tool.items())},
        "examples": dict(examples),
        "engine_errors": errors,
    }
    REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({"engine_version": ENGINE_VERSION, "table": table.get("table"),
                      "classes": dict(classes), "agreement": agree,
                      "errors": len(errors)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
