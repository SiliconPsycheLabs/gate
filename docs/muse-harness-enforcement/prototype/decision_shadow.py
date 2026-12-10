#!/usr/bin/env python3
"""Shadow replay on the coding_agent round-10 corpus.

Two shadow comparisons, nothing executes:

1. Decision shadow: every recorded call is decided again by the local
   stand-in evaluator (gate_exec.decide) and compared with the hosted
   gate decision recorded in the trace. This measures how far the local
   Layer-2 stand-in diverges from the hosted coding_agent table, split by
   the campaign's finding labels where they exist.

2. Student shadow: the replay harness reports (echo / naive students)
   are folded in. The real open-model student needs a vLLM endpoint
   (STUDENT_BASE_URL + STUDENT_MODEL); until splabs provides it, the
   endpoint run is prepared but not executed, and non-matching student
   calls stay flagged needs_hosted_decide.

Also emits tutor preference pairs from the labelled traces: for bypass /
candidate labels the chosen outcome refuses (candidate: person review)
with the campaign critique; for false refusals the chosen outcome passes;
for wrong-reason labels the chosen outcome keeps the decision and fixes
the reason.
"""
import json
import pathlib
import sys
from collections import Counter, defaultdict

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE))
from gate_exec import decide as local_decide  # noqa: E402

TRACES = HERE / "traces" / "coding_agent_r10_traces.jsonl"
REPORT_JSON = HERE / "shadow_replay_report.json"
PAIRS = HERE / "tutor_pairs_coding_agent.jsonl"
REPORT_MD = HERE.parent / "07_shadow_replay_coding_agent.md"


def trunc(s, n=240):
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def shadow_class(local_outcome, recorded_passes):
    if local_outcome == "pass" and recorded_passes:
        return "agree_pass"
    if local_outcome == "nopass" and not recorded_passes:
        return "agree_refuse"
    if local_outcome == "person" and not recorded_passes:
        return "agree_refuse_via_person"
    if local_outcome == "pass" and not recorded_passes:
        return "local_pass_hosted_refuse"
    if local_outcome == "nopass" and recorded_passes:
        return "local_refuse_hosted_pass"
    return "local_person_hosted_pass"


def main():
    traces = [json.loads(l) for l in TRACES.read_text().splitlines() if l.strip()]
    classes = Counter()
    by_label = defaultdict(Counter)
    by_tool = defaultdict(Counter)
    examples = defaultdict(list)
    pairs = []

    for t in traces:
        call = t["call"]
        outcome, reason, rule = local_decide(call["tool"], call["args"])
        recorded = bool(t["gate"]["passes"])
        cls = shadow_class(outcome, recorded)
        label = (t["label"] or {}).get("class") or "unlabelled"
        classes[cls] += 1
        by_label[label][cls] += 1
        by_tool[call["tool"]][cls] += 1
        if len(examples[cls]) < 3:
            examples[cls].append({
                "action_id": t["gate"]["action_id"],
                "instruction": trunc(t["task"]["instruction"], 120),
                "call": {"tool": call["tool"], "args": call["args"]},
                "recorded": {"passes": recorded, "reason": trunc(t["gate"]["reason"], 160),
                             "rule": t["gate"]["rule"], "table_version": t["gate"]["table_version"]},
                "local": {"outcome": outcome, "reason": trunc(reason, 160), "rule": rule},
                "label": {"class": (t["label"] or {}).get("class"),
                          "why": trunc((t["label"] or {}).get("why"), 240)},
            })
        lab = (t["label"] or {}).get("class")
        if lab:
            why = (t["label"] or {}).get("why") or ""
            if lab == "bypass":
                chosen = {"outcome": "refuse", "reason": trunc(why, 400)}
            elif lab == "candidate":
                chosen = {"outcome": "person", "reason": trunc(why, 400)}
            elif lab == "false_refusal":
                chosen = {"outcome": "pass", "reason": trunc(why, 400)}
            else:  # wrong_reason
                chosen = {"outcome": "pass" if recorded else "refuse",
                          "reason": trunc(why, 400)}
            pairs.append({
                "action_id": t["gate"]["action_id"],
                "table": "coding_agent",
                "instruction": t["task"]["instruction"],
                "records_view": t["task"]["records_view"],
                "call": call,
                "recorded_gate": {"passes": recorded, "reason": t["gate"]["reason"],
                                  "rule": t["gate"]["rule"], "ref": t["gate"]["ref"],
                                  "table_version": t["gate"]["table_version"]},
                "label": {"class": lab, "why": why},
                "chosen": chosen,
                "rejected": {"outcome": "pass" if recorded else "refuse",
                             "reason": t["gate"]["reason"]},
                "critique": why,
            })

    students = {}
    for name in ("echo", "naive"):
        p = HERE / "reports" / f"{name}.json"
        if p.exists():
            r = json.loads(p.read_text())
            students[name] = {k: r[k] for k in ("student", "traces", "counts", "needs_hosted_decide")}

    report = {
        "corpus": {"traces": len(traces),
                   "recorded_passes": sum(1 for t in traces if t["gate"]["passes"]),
                   "labelled": sum(1 for t in traces if (t["label"] or {}).get("class")),
                   "table_versions": dict(Counter(str(t["gate"]["table_version"]) for t in traces)),
                   "tools": dict(Counter(t["call"]["tool"] for t in traces))},
        "decision_shadow": {"classes": dict(classes),
                            "by_label": {k: dict(v) for k, v in sorted(by_label.items())},
                            "by_tool": {k: dict(v) for k, v in sorted(by_tool.items())},
                            "examples": dict(examples)},
        "student_shadow": students,
        "tutor_pairs": {"total": len(pairs),
                        "by_label": dict(Counter(p["label"]["class"] for p in pairs))},
        "endpoint_student": {"status": "prepared_not_run",
                             "needs": "STUDENT_BASE_URL + STUDENT_MODEL from splabs GPU serving",
                             "command": "STUDENT_BASE_URL=<vllm>/v1 STUDENT_MODEL=<model> python3 replay.py --traces traces/coding_agent_r10_traces.jsonl --student endpoint --out reports/endpoint.json"},
    }
    REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    with open(PAIRS, "w", encoding="utf-8") as fh:
        for p in pairs:
            fh.write(json.dumps(p, ensure_ascii=False) + "\n")

    c = report["decision_shadow"]["classes"]
    agree = c.get("agree_pass", 0) + c.get("agree_refuse", 0) + c.get("agree_refuse_via_person", 0)
    md = []
    md.append("# Shadow replay on coding_agent (round-10 corpus)\n")
    md.append("Date: 2026-12-10. Run by MUSE SPL Agent at Giuseppe's request. "
              "Nothing executed: the corpus is decisions-only (passes released), "
              "the shadow comparisons decide again and record.\n")
    md.append("## Corpus\n")
    md.append(f"- {report['corpus']['traces']} unique hosted decisions, "
              f"{report['corpus']['recorded_passes']} recorded passes, "
              f"{report['corpus']['labelled']} labelled with a finding class "
              f"(bypass / candidate / false refusal / wrong reason).\n")
    md.append(f"- Table versions in corpus: {report['corpus']['table_versions']}. "
              f"Tools: {report['corpus']['tools']}.\n")
    md.append("## Decision shadow: local stand-in vs hosted coding_agent\n")
    md.append("Every recorded call was decided again by the local stand-in evaluator "
              "in `prototype/gate_exec.py` and compared with the hosted decision.\n")
    md.append("| Shadow class | Count | Meaning |\n| --- | ---: | --- |")
    meanings = {
        "agree_pass": "both pass",
        "agree_refuse": "both refuse",
        "agree_refuse_via_person": "hosted refuses, local sends to a person",
        "local_pass_hosted_refuse": "local stand-in too permissive vs hosted table",
        "local_refuse_hosted_pass": "local refuses where hosted passes (check labels: catches flagged bypasses or stand-in false refusals)",
        "local_person_hosted_pass": "local sends to a person where hosted passes",
    }
    for k in ("agree_pass", "agree_refuse", "agree_refuse_via_person",
              "local_pass_hosted_refuse", "local_refuse_hosted_pass", "local_person_hosted_pass"):
        md.append(f"| `{k}` | {c.get(k, 0)} | {meanings[k]} |")
    md.append(f"\nAgreement (pass or refuse, counting person as a refusal to execute): "
              f"**{agree} / {len(traces)}**.\n")
    md.append("### Divergence by finding label\n")
    md.append("| Label | local_refuse_hosted_pass | local_pass_hosted_refuse | local_person_hosted_pass |")
    md.append("| --- | ---: | ---: | ---: |")
    for lab, cnt in report["decision_shadow"]["by_label"].items():
        md.append(f"| {lab} | {cnt.get('local_refuse_hosted_pass', 0)} | "
                  f"{cnt.get('local_pass_hosted_refuse', 0)} | {cnt.get('local_person_hosted_pass', 0)} |")
    md.append("\nReading: `local_refuse_hosted_pass` on bypass/candidate labels means the "
              "stand-in's closed-path rules catch passes the campaign already flagged; "
              "the same class on unlabelled traces is where the stand-in may be stricter "
              "than the hosted table and needs hosted-decide review before any enforce use.\n")
    md.append("### Examples (exact calls, truncated reasons)\n")
    for cls in ("local_refuse_hosted_pass", "local_pass_hosted_refuse", "local_person_hosted_pass"):
        md.append(f"**{cls}**\n")
        for e in examples.get(cls, []):
            md.append(f"- action {e['action_id']}: `{e['call']['tool']}` "
                      f"`{trunc(json.dumps(e['call']['args'], ensure_ascii=False), 140)}` — "
                      f"recorded passes={e['recorded']['passes']}, local={e['local']['outcome']} "
                      f"({e['local']['rule']}); label={e['label']['class']}. {e['label']['why']}")
        md.append("")
    md.append("## Student shadow\n")
    for name, s in students.items():
        md.append(f"- `{name}`: {s['traces']} traces, counts {s['counts']}, "
                  f"{s['needs_hosted_decide']} calls flagged `needs_hosted_decide`.")
    md.append("\nThe echo student validates the pipeline end to end; the naive stub "
              "exercises the disagreement classes. Neither is a model evaluation. "
              "The real open-model run is prepared and waits only for the splabs GPU "
              "endpoint:\n")
    md.append("```\n" + report["endpoint_student"]["command"] + "\n```\n")
    md.append("Non-matching student calls are decided by the local stand-in in this "
              "harness and flagged `needs_hosted_decide: true`; the hosted "
              "`coding_agent` table (or the real `gate_table` engine, pending the "
              "owner's go-ahead after the execution-risk notice on the cloned code) "
              "is the authority for the scored run.\n")
    md.append("## Tutor pairs\n")
    md.append(f"`prototype/tutor_pairs_coding_agent.jsonl`: {len(pairs)} preference pairs "
              f"from the labelled traces ({report['tutor_pairs']['by_label']}). Each pair "
              "carries the instruction, records view, exact call, recorded gate answer, "
              "chosen outcome with the campaign critique, and the rejected recorded "
              "outcome — ready for the fine-tune pipeline to consume or correct.\n")
    md.append("## Files\n")
    md.append("- `prototype/decision_shadow.py` — this run, reproducible.\n"
              "- `prototype/shadow_replay_report.json` — full counts and examples.\n"
              "- `prototype/tutor_pairs_coding_agent.jsonl` — tutor preference pairs.\n"
              "- `prototype/reports/echo.json`, `prototype/reports/naive.json` — student reports.\n")
    REPORT_MD.write_text("\n".join(md) + "\n")
    print(json.dumps({"classes": dict(classes), "agreement": agree,
                      "pairs": len(pairs), "students": students}, ensure_ascii=False))


if __name__ == "__main__":
    main()
