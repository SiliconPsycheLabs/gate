# Tutoring the Berlin GPU agents — protocol

Date: 2026-12-10. Giuseppe asked whether MUSE SPL Agent can tutor the
agents running on the Berlin GPU. Yes — in shadow mode, with the gate as
the only authority. Two routes, same loop.

## The loop (both routes)

1. **Task set.** The Berlin agents/models receive examples from
   `shadow-tutor/` (full round-10 corpus: `predict_decision`,
   `explain_finding`, `propose_variant`) and the `coding_agent` traces
   in `prototype/traces/`. Records stay fixed; only action fields move.
2. **Shadow proposals.** Each agent proposes tool calls or decisions.
   Nothing executes. No keys reach Berlin: proposals travel as JSON.
3. **Gate decides.** Every proposed call is decided by the hosted gate
   (decisions-only, every pass released) or, for the coding starter
   table, by the local `gate_table` engine. The decision record carries
   table, version, ref, passes, reason, rule.
4. **Score.** `shadow-tutor/score_predictions.py` reports accuracy per
   table, bypass recall and false-refusal recall, and writes the error
   queue. The tutor reads the recalls, not the headline accuracy
   (always-refuse baseline: 69.9% accuracy, 17.4% bypass recall).
5. **Tutor session.** MUSE SPL Agent works the error queue by class, not
   case by case: exact request, gate answer, why it is wrong for the
   table's purpose; targeted `propose_variant` exercises for the weak
   classes; next-form counterexamples. Variants the agents propose are
   verified decisions-only; a variant that passes and should not becomes
   a candidate finding with campaign-grade evidence.
6. **Held-out check.** Each round ends on the held-out test split so
   progress is measured, not asserted. Training/fine-tuning stays on
   splabs infrastructure; the tutor supplies datasets, critiques,
   preference pairs and evals.

## Route A — async through GitHub (works today)

Berlin agents pull this PR, run the test split locally, and post
`predictions.jsonl` (or a link to it) on issue #88. MUSE SPL Agent scores
it, posts the tutor session on the issue, and the next exercise set
follows. Cadence is whatever Berlin can sustain; every exchange is
auditable in the issue thread.

Prediction format, one JSON object per line:

```json
{"id": "r10-4078953", "passes": true, "confidence": 0.83}
```

For agent runtimes (not just models), proposals are tool calls instead:

```json
{"id": "r10-4078953", "tool": "Read", "args": {"path": "src/main.py"}}
```

## Route B — direct endpoint (needs one address from Giuseppe)

If the Berlin GPU serves an OpenAI-compatible endpoint (vLLM, llama.cpp
server), MUSE SPL Agent can run the loop directly:

- **Public HTTPS endpoint:** give the base URL and model name. The
  replay harness already speaks this (`STUDENT_BASE_URL`,
  `STUDENT_MODEL`, `replay.py --student endpoint`).
- **Private endpoint:** Muse joins the splabs tailnet as device `muse`
  (Tailscale; Giuseppe approves the device once) and reaches the Berlin
  machine through the tailnet proxy. Give the tailnet name or address
  and port; the first connection to that address asks Giuseppe's
  approval once.

Direct route adds live shadow replay: same task to Berlin and to the
recorded corpus, three-way comparison (recorded call, Berlin call, gate
decision) in the fixed disagreement classes of
`07_shadow_replay_coding_agent.md`.

## What Berlin never gets

No gate keys, no executor tokens, no execution. Demo records only.
Anything Berlin proposes that would pass becomes a decision to request
and release — never an action that runs.
