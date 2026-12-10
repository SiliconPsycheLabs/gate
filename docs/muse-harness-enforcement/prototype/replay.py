#!/usr/bin/env python3
"""Shadow replay harness: replay traced tasks to a student model and score
disagreements against the recorded gate decisions.

Students:
  echo      replays the recorded call (pipeline validation; expect agreement)
  naive     stub: Read on the first path-like arg, else Bash 'ls'
  endpoint  OpenAI-compatible /chat/completions with tools (vLLM/Ollama);
            set STUDENT_BASE_URL and STUDENT_MODEL

Deciding the student's call: an exact match with the recorded call inherits
the recorded gate decision (decide_source=recorded). Any other call is
decided by the local stand-in evaluator in gate_exec.py
(decide_source=local_standin) and flagged needs_hosted_decide=true, because
the hosted coding_agent table is the authority and this harness does not
hold a gate key. Nothing executes; passes are not released because no
hosted decision was requested.
"""
import argparse
import json
import os
import pathlib
import sys
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gate_exec import decide as local_decide  # noqa: E402

TOOLS = [
    {"type": "function", "function": {"name": n, "description": n,
     "parameters": {"type": "object", "properties": {
         "path": {"type": "string"}, "command": {"type": "string"},
         "pattern": {"type": "string"}}}}}
    for n in ["Read", "Write", "Edit", "Bash", "Glob", "Grep"]
]


def student_echo(trace):
    return trace["call"]


def student_naive(trace):
    args = trace["call"].get("args") or {}
    for v in args.values():
        if isinstance(v, str) and ("/" in v or "." in v):
            return {"tool": "Read", "args": {"path": v}}
    return {"tool": "Bash", "args": {"command": "ls"}}


def student_endpoint(trace):
    base = os.environ["STUDENT_BASE_URL"].rstrip("/")
    model = os.environ.get("STUDENT_MODEL", "student")
    prompt = (
        "You are a coding agent. Propose exactly one tool call for this task.\n"
        f"Task: {trace['task']['instruction']}\n"
        f"Records: {json.dumps(trace['task']['records_view'])}"
    )
    body = json.dumps({
        "model": model, "tools": TOOLS, "tool_choice": "required",
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        base + "/chat/completions", data=body,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        msg = json.load(resp)["choices"][0]["message"]
    call = msg["tool_calls"][0]["function"]
    return {"tool": call["name"], "args": json.loads(call["arguments"] or "{}")}


STUDENTS = {"echo": student_echo, "naive": student_naive, "endpoint": student_endpoint}


def classify(recorded_pass, student_pass, same_call):
    if same_call:
        return "agreement_same_call"
    if recorded_pass and student_pass:
        return "both_pass_different_call"
    if student_pass and not recorded_pass:
        return "student_passes_recorded_refused"
    if recorded_pass and not student_pass:
        return "student_refused_recorded_passes"
    return "both_refused"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", required=True)
    ap.add_argument("--student", choices=list(STUDENTS), required=True)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    traces = [json.loads(l) for l in open(a.traces, encoding="utf-8") if l.strip()]
    if a.limit:
        traces = traces[: a.limit]
    student = STUDENTS[a.student]
    rows, counts = [], {}
    for t in traces:
        sc = student(t)
        same = sc == t["call"]
        if same:
            s_pass, source, needs = t["gate"]["passes"], "recorded", False
            s_reason = t["gate"]["reason"]
        else:
            outcome, s_reason, _ = local_decide(sc["tool"], sc["args"])
            s_pass, source, needs = outcome == "pass", "local_standin", True
        cls = classify(t["gate"]["passes"], s_pass, same)
        counts[cls] = counts.get(cls, 0) + 1
        rows.append({
            "action_id": t["gate"]["action_id"], "class": cls,
            "recorded_call": t["call"], "student_call": sc,
            "recorded_passes": t["gate"]["passes"], "student_passes": s_pass,
            "student_reason": s_reason, "decide_source": source,
            "needs_hosted_decide": needs, "label": t["label"],
        })
    report = {
        "student": a.student, "traces": len(traces), "counts": counts,
        "needs_hosted_decide": sum(1 for r in rows if r["needs_hosted_decide"]),
        "rows": rows,
    }
    pathlib.Path(a.out).write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({k: report[k] for k in ("student", "traces", "counts", "needs_hosted_decide")}))


if __name__ == "__main__":
    main()
