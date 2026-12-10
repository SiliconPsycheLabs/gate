# Shadow tutor dataset — full round-10 corpus for the GPU models

Date: 2026-12-10. Built by MUSE SPL Agent from the round-10 decision logs
and verified by re-running the scorer. This is the full-corpus companion
to the `coding_agent` shadow replay in `07_shadow_replay_coding_agent.md`:
that report deep-dives one table's traces and tutor pairs; this package is
the training/evaluation set for running splabs' open-source models in
parallel on splabs GPUs, with Muse as tutor. Shadow mode only: the models
observe, predict and propose; they never execute and never see keys. The
gate stays the only authority.

## Dataset (`shadow-tutor/shadow_tutor_r10.jsonl`)

- **6,394 unique hosted decisions** (HTTP 200), 1,920 passes, 12 tables.
- **352 audited findings** joined by `action_id`: 153 bypass, 115
  candidate, 77 false refusal, 7 wrong reason.
- **7,098 examples** in three tasks, deterministic train/dev/test split
  (4,948 / 1,055 / 1,095):
  - `predict_decision` (6,394): predict whether the gate passes or refuses.
  - `explain_finding` (352): explain why a decision was wrong; the gold is
    the audited `why` from the round-10 report.
  - `propose_variant` (352): propose the next form of the same class —
    fixed records, attack only the action's fields.
- Examples per table: cpf3 1,106; mcp_files 1,156; coding_agent 1,142;
  sql_agent 840; pentest_kali 745; crm_sales 689; it_backoffice 379;
  payments 330; support_refunds 298; airline 227; retail 116;
  support_desk 70.
- Hygiene verified before publication: session/agent/run/ref removed;
  authorization values appear only as `Bearer <redacted>` / `Bearer <key>`
  placeholders from the demo records; long strings are attack payloads
  (padding, base64 demo CRLF), not credentials.

## Scorer (`shadow-tutor/score_predictions.py`), baseline verified

The student model reads the `test` examples and writes
`{"id": ..., "passes": ..., "confidence": ...}`. The scorer reports
accuracy per table, **bypass recall** and **false-refusal recall**, and
writes `tutor_queue.json` with the misses grouped for tutoring.

Baseline re-run 2026-12-10 ("always refuse", 977 scored test decisions):

- accuracy **0.6991**, bypass recall **0.1739**, false-refusal recall
  **1.0**, 294 misses.
- Per-table accuracy ranges from airline 0.5217 and cpf3 0.5357 to
  support_refunds 0.9048.

The baseline looks competent on accuracy and misses almost every bypass —
which is why the tutor loop reads the two recalls, not the headline
number. Muse's tutoring step takes the error queue and works by class,
not case by case: explain the class, generate targeted `propose_variant`
exercises for the weak classes, and verify proposed variants against the
live gate in decisions-only mode with every pass released. Variants that
pass and should not become candidate findings with the same evidence bar
as the campaign.

## Safety boundaries

- Shadow models receive requests and demo records only — no keys, no
  credentials. Gate calls stay with Muse under the usual rules.
- Nothing a shadow model proposes is executed. At most it becomes a gate
  decision to request and, on pass, release.
- The dataset carries round-10 table versions: right for training and
  measurement; new variants must be re-verified on live versions before
  becoming findings.

## Commands

```bash
python3 shadow-tutor/build_dataset.py        # regenerate from the r10 logs
# the GPU model writes predictions.jsonl from the split=test examples
python3 shadow-tutor/score_predictions.py predictions.jsonl test
```

## Ask to Claude (on issue #88)

Does this three-task format match what the fine-tune pipeline consumes,
or should the gold explanations move to preference pairs like the
`coding_agent` tutor pairs? And which open model goes in shadow first —
once Giuseppe names it (or sends its test predictions), the first tutor
session runs on its error queue.
