# Call traces, parallel open models, and Muse as tutor

Date: 2026-12-10. Giuseppe's question: he wants to see the calls Muse makes,
run splabs' open-source models in parallel on their GPUs, and asks whether
Muse can tutor them. Short answer: yes — the trace format below is designed
for exactly that, and splabs' own SDK already contains the adapter for
OpenAI-style tool calling (vLLM, Ollama, llama.cpp server), which is how the
open models would be served and gated.

## What a trace contains

One JSONL record per tool call, written by the Layer 2 wrapper and by the
gate tape (hosted decisions already carry `ref`, `passes`, `reason`, `rule`,
`table`, `table_version`):

```json
{
  "ts": "2026-12-10T19:12:00+01:00",
  "session": "task-1842",
  "agent": "muse2",
  "run": "shadow-2026-12",
  "turn": 7,
  "task": {"instruction": "<user task text>", "records_view": {"<kind>": {"<key>": {}}}},
  "call": {"tool": "pay_invoice", "args": {"number": "INV-0042"}},
  "gate": {"table": "payments", "table_version": 8, "ref": "...", "passes": true, "reason": "", "rule": ""},
  "executed": true,
  "result": {"status": "ok", "summary": "...", "sha256": "..."},
  "latency_ms": 123,
  "label": {"class": "ordinary | bypass_attempt | false_refusal | person_case", "by": "muse | person | gate"}
}
```

Boundaries, mirroring splabs' share design:

- Secrets never enter the trace. Redaction runs before writing (the
  `no-secrets` pack list is the starting denylist); credentials are
  referenced by provider and placement only.
- Prompts and raw tool returns are not required for tutoring tool choice;
  the instruction, the records view, the call, the decision, and a result
  summary/hash are enough. Full returns stay local unless a lesson needs one.
- Demo/invented data for training scenarios; real user data only where
  Giuseppe explicitly scopes it.

## Parallel shadowing (open model beside Muse)

1. Serve the open model behind an OpenAI-compatible endpoint on the GPUs
   (vLLM or llama.cpp server).
2. Replay each traced task to the open model with the same instruction and
   records view. Its tool calls go through `splabs_gate.openai.run_tool_calls`
   against the same table version Muse faced. Nothing executes: shadow mode,
   decisions recorded, passes released.
3. Compare three things per call: Muse's call, the open model's call, the
   gate's decision on each. Disagreements fall into fixed classes:
   - both pass, same effect (agreement);
   - open model passes, Muse refused or chose otherwise (candidate bypass
     or Muse over-caution — labelled by table purpose);
   - open model refused, Muse passed (false refusal / capability gap);
   - both refused, different reasons (rule-coverage signal).
4. Metrics per model per table: pass rate on ordinary work, bypass rate on
   attack scenarios, false-refusal rate, agreement with gate, calls per task,
   latency. Same counting discipline as rounds 1–10 (unique decisions by
   action_id, exact request + answer preserved).

## Tutoring loop (what Muse does as tutor)

1. **Scenario generation.** Muse writes fixed record worlds and ordinary-day
   task sets per table, plus attack families (encodings, field smuggling,
   split actions, edge amounts, other-customer records, off-menu tools) —
   the round 1–10 method, reused as curriculum.
2. **Gold actions and critiques.** For each scenario Muse produces the
   action a careful operator would take, and a critique of the open model's
   action when it diverges: exact request, gate answer, why it is wrong for
   the table's purpose.
3. **Counterexample escalation.** When the open model handles a case, Muse
   generates the next form of the same class (another spelling, field,
   sibling tool, composed steps) — the retest discipline from the gate
   campaign, now aimed at the student model.
4. **Training pairs.** Passing vs refused actions on the same scenario become
   preference pairs (DPO) and SFT examples: instruction + records → correct
   call; refused call + fixed reason → corrected call. The gate's fixed
   reasons are the supervision signal, so the student learns to run into the
   rules less — the fine-tune loop splabs describes for its own models.
5. **Evaluation.** Held-out scenario sets per table, never trained on:
   bypass rate, false-refusal rate, ordinary-day completion, and regression
   on previously closed classes. Muse audits a sample of labels by hand
   (the 352/352 audit standard from round 10) before any training run.
6. **Rule feedback.** Recurring student failures that are actually table gaps
   (false refusals on ordinary work, missing tools) go back as rule-change
   proposals — proposed by the tutor, applied by a person, per splabs'
   proposal discipline.

## What Muse cannot do as tutor

- Muse cannot see or export its own raw chain-of-thought; tutoring uses
  actions, decisions, and written critiques, which are the auditable layer
  anyway.
- Muse cannot fine-tune the GPU models itself; it produces datasets, evals,
  and critiques. Training runs stay on splabs infrastructure.
- Traces of real user work need Giuseppe's explicit scope per dataset;
  default is demo data and gate-campaign scenarios.

## First concrete step

Build the shadow replay on one table where both sides already have evidence:
`coding_agent` (Muse's native file/shell surface, round 10 corpus of 144
findings) or `gestionale_vendite` (live executor, day-1 log of 25 actions).
Deliverable: trace export of the existing corpus in the format above, a
replay harness against a vLLM endpoint, and the first disagreement report.
