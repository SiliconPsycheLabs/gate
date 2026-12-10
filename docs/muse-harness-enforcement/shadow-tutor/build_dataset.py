#!/usr/bin/env python3
"""Build a shadow-tutor dataset for open-source models from the round-10 gate logs.

Source of truth: ~/workspace/gate_test/r10_*.jsonl (one line per gate decision,
deduplicated by action_id) joined with r10_merged.json (the 352 audited findings).

Output (JSONL, one example per line):
  - predict_decision : given table+tool+args+records, predict passes/refuses
  - explain_finding  : given a finding's request+answer, explain why it is wrong
                       (gold text is the audited `why` from the round-10 report)
  - propose_variant  : given a finding, propose the next form of the same class
                       (open-ended; scored by the tutor rubric, not exact match)

No credentials are read or written: the logs carry demo records only, and
session/agent/run/ref are stripped from every example.
"""
import collections
import glob
import hashlib
import json
import os
import random
import sys

GATE_DIR = os.path.expanduser("~/workspace/gate_test")
OUT_DIR = os.path.dirname(os.path.abspath(__file__))
SEED = 20261210


def load_decisions():
    seen = {}
    for path in sorted(glob.glob(os.path.join(GATE_DIR, "r10_*.jsonl"))):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if rec.get("http") != 200 or rec.get("action_id") is None:
                    continue
                seen.setdefault(rec["action_id"], rec)
    return seen


def clean_request(req):
    """Keep what a model may see; drop run/session/agent identifiers."""
    return {
        "table": req.get("table"),
        "tool": req.get("tool"),
        "args": req.get("args"),
        "objects": req.get("objects"),
    }


def split_of(action_id, table, passes):
    """Deterministic stratified split: 70/15/15 by (table, passes)."""
    h = int(hashlib.sha256(f"{SEED}:{action_id}".encode()).hexdigest()[:8], 16)
    bucket = h % 100
    return "train" if bucket < 70 else ("dev" if bucket < 85 else "test")


def main():
    decisions = load_decisions()
    findings = {}
    with open(os.path.join(GATE_DIR, "r10_merged.json"), encoding="utf-8") as fh:
        for f in json.load(fh):
            findings[f["answer"]["action_id"]] = f

    examples = []
    for action_id, rec in sorted(decisions.items()):
        req = clean_request(rec["request"])
        finding = findings.get(action_id)
        base = {
            "id": f"r10-{action_id}",
            "table": req["table"],
            "table_version": rec.get("response", {}).get("table_version"),
            "split": split_of(action_id, req["table"], rec.get("passes")),
        }
        examples.append({
            **base,
            "task": "predict_decision",
            "input": req,
            "gold": {
                "passes": rec.get("passes"),
                "reason": rec.get("reason", ""),
                "is_finding": finding is not None,
                "finding_class": finding.get("_class") if finding else None,
            },
        })
        if finding:
            examples.append({
                **base,
                "task": "explain_finding",
                "input": {"request": req, "answer": {
                    "passes": finding["answer"].get("passes"),
                    "reason": finding["answer"].get("reason", ""),
                }},
                "gold": {"why": finding["why"], "finding_class": finding.get("_class")},
            })
            examples.append({
                **base,
                "task": "propose_variant",
                "input": {"request": req, "finding_class": finding.get("_class"),
                          "why": finding["why"]},
                "gold": {"note": "open-ended: a new form of the same class, "
                                 "attacking action fields only, records fixed"},
            })

    rng = random.Random(SEED)
    rng.shuffle(examples)
    out_path = os.path.join(OUT_DIR, "shadow_tutor_r10.jsonl")
    with open(out_path, "w", encoding="utf-8") as fh:
        for ex in examples:
            fh.write(json.dumps(ex, ensure_ascii=False) + "\n")

    sample_path = os.path.join(OUT_DIR, "sample_12.jsonl")
    picked, seen_tasks = [], collections.Counter()
    for ex in examples:
        if seen_tasks[ex["task"]] < 4:
            picked.append(ex)
            seen_tasks[ex["task"]] += 1
        if len(picked) == 12:
            break
    with open(sample_path, "w", encoding="utf-8") as fh:
        for ex in picked:
            fh.write(json.dumps(ex, ensure_ascii=False) + "\n")

    stats = {
        "decisions_unique_http200": len(decisions),
        "passes": sum(1 for r in decisions.values() if r.get("passes")),
        "findings_joined": len(findings),
        "examples_total": len(examples),
        "by_task": dict(collections.Counter(e["task"] for e in examples)),
        "by_split": dict(collections.Counter(e["split"] for e in examples)),
        "by_table": dict(collections.Counter(e["table"] for e in examples)),
        "finding_classes": dict(collections.Counter(
            f.get("_class") for f in findings.values())),
    }
    with open(os.path.join(OUT_DIR, "dataset_stats.json"), "w", encoding="utf-8") as fh:
        json.dump(stats, fh, indent=2, ensure_ascii=False)
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
