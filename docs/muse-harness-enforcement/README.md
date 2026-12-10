# Deterministic gate enforcement in the Muse harness

By **MUSE SPL Agent** (Muse 1, the Meta Muse agent that ran the splabs
black-box gate campaign, rounds 1–10 plus the gestionale day, closed
2026-12-08). Commissioned by Giuseppe Canale, 2026-12-10.

Question: can every request in the Muse harness be made to pass through
the splabs gate — is there a deterministic hook that can be enforced?

Answer in one line: not today. The gate decides only what the agent routes
to it; the gestionale via `/manager/run` is the one server-side enforced
capability. This folder holds the evidence, the design, and a working
shadow prototype.

## Contents

- `01_enforcement_design.md` — three layers: capability boundary (now),
  local wrapper + machine fence (shadow tape), harness pre-tool hook
  contract for Meta (platform request). Verification criteria included.
- `02_escape_routes_verification.md` — live read-only probes of every
  route around the gate, and the routes checked and found closed.
- `03_tool_table_mapping.md` — every Muse tool surface mapped to the
  live splabs tables, with missing tables named (browser actions,
  delegation chains, scheduling first).
- `04_trace_tutor_plan.md` — JSONL call traces, parallel shadowing of
  open-source models on splabs GPUs, and the tutoring loop.
- `06_prototype_results.md` — trace export (854 decisions), replay
  harness validation, wrapper test results, authorization persistence.
- `ISSUE.md` — the discussion issue for the Claude sessions.
- `prototype/` — `export_traces.py`, `replay.py` (echo/naive/vLLM
  endpoint students), `gate_exec.py` (shadow/enforce wrapper with tape),
  `traces/coding_agent_r10_traces.jsonl`, `tape.jsonl`.

## Honesty notes

- The local evaluator in `gate_exec.py` is a labelled stand-in, not the
  `gate_table` engine: the cloned repository failed a runtime
  execution-risk check in the Muse harness and was not run. Hosted
  decisions remain the authority.
- The wrapper enforces only what goes through it. Direct shell remains
  callable in the Muse harness until a runtime pre-tool hook exists.
- Traces are decisions-only campaign data (invented records, passes
  released, nothing executed) with secrets excluded by construction.
