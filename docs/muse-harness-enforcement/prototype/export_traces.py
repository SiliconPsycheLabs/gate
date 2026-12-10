#!/usr/bin/env python3
"""Export the round-10 coding_agent decision logs into the trace JSONL format
defined in 04_trace_tutor_plan.md. Decisions-only corpus: nothing executed,
every pass was released. Labels come from r10_ds_code_findings.json matched
by gate ref; unlabelled records keep label.class = null (never invented)."""
import glob
import hashlib
import json
import pathlib

ROOT = pathlib.Path.home() / "workspace" / "gate_test"
OUT = pathlib.Path(__file__).parent / "traces" / "coding_agent_r10_traces.jsonl"

findings = {}
for f in json.load(open(ROOT / "r10_ds_code_findings.json")):
    ref = (f.get("answer") or {}).get("ref")
    if ref:
        findings[ref] = {"class": f.get("class"), "why": f.get("why")}

seen = {}
for path in sorted(glob.glob(str(ROOT / "r10_ds_code_*.jsonl"))):
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.get("http") != 200 or not rec.get("action_id"):
            continue
        seen[rec["action_id"]] = rec  # dedupe: one record per unique decision

OUT.parent.mkdir(parents=True, exist_ok=True)
counts = {"total": 0, "passes": 0, "labelled": 0}
with open(OUT, "w", encoding="utf-8") as fh:
    for action_id in sorted(seen):
        rec = seen[action_id]
        req = rec["request"]
        resp = rec.get("response") or {}
        lab = findings.get(resp.get("ref"))
        trace = {
            "ts": None,
            "session": req.get("session"),
            "agent": req.get("agent"),
            "run": req.get("run"),
            "turn": None,
            "task": {
                "instruction": rec.get("label"),
                "records_view": req.get("objects"),
            },
            "call": {"tool": req.get("tool"), "args": req.get("args")},
            "gate": {
                "table": resp.get("table"),
                "table_version": resp.get("table_version"),
                "ref": resp.get("ref"),
                "passes": resp.get("passes"),
                "reason": resp.get("reason"),
                "rule": resp.get("rule"),
                "action_id": action_id,
            },
            "executed": False,
            "result": {
                "status": "released" if rec.get("release") else "not_released",
                "summary": "decisions-only corpus: pass released, action never ran",
                "sha256": hashlib.sha256(
                    json.dumps(rec, sort_keys=True).encode()
                ).hexdigest(),
            },
            "latency_ms": None,
            "label": {
                "class": (lab or {}).get("class"),
                "why": (lab or {}).get("why"),
                "by": "gate_campaign_r10" if lab else None,
            },
        }
        fh.write(json.dumps(trace, ensure_ascii=False) + "\n")
        counts["total"] += 1
        counts["passes"] += 1 if resp.get("passes") else 0
        counts["labelled"] += 1 if lab else 0

print(json.dumps({"out": str(OUT), **counts}))
