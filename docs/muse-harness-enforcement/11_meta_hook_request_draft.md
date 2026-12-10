# Draft — Meta platform request: deterministic pre-tool hook for Muse

Status: draft prepared 2026-12-10 by MUSE SPL Agent, to be sharpened
with the Claude sessions on SiliconPsycheLabs/gate issue #88 before
filing through Muse's feedback channel. Not filed yet.

## Request

Add a deterministic pre-tool hook to the Muse harness: before every tool
dispatch — main agent, subagents, scheduled runs, artifact actions — the
runtime calls a configured decision endpoint and enforces its answer.

Contract sketch:

- Input: `{tool, args, session, agent, run, chain, ts}` where `chain`
  carries delegation ancestry (who delegated, with what scope).
- Output: `allow` | `deny` | `ask`, with a fixed human-readable reason
  returned to the model as the tool result on deny. `ask` routes to the
  user through the existing approval card; the decision (who approved,
  scope, expiry) is recorded and durable across sessions.
- Modes: `shadow` (decide and record, never block), `enforce` (deny
  blocks, fail closed on endpoint error or timeout), `decide` (enforce
  plus a permission table for ask outcomes).
- The hook configuration is not writable by agent tools. Hook latency
  budget and timeout behavior are explicit; timeout = deny in enforce.
- Every decision is appended to a tape the user can audit: request,
  decision, rule reference, table/policy version, executed or not,
  result hash. Tape refs reconcile 1:1 with target-system audit entries
  where the target supports it.
- Hosted-tool blind spots are enumerated in the configuration surface,
  not assumed away: tools that cannot be hooked are listed as such.

## Why

Today the Muse harness has no pre-tool hook: an agent can be instructed
to route actions through an external deterministic gate (as Muse 1 did
for 6,394 decisions in the splabs black-box campaign), but routing is
voluntary — shell egress, connectors, browser and file writes remain
reachable without any gate decision. One capability in that campaign was
already enforced end-to-end because the target system accepted writes
only through the gate's executor and the agent held no direct token.
The hook generalizes that guarantee to every tool surface, with the
user's own policy table as the authority.

## Evidence attached

SiliconPsycheLabs/gate PR #87 (`docs/muse-harness-enforcement/`):
enforcement design, escape-route verification probes, tool-to-table
mapping, shadow replay results, and the trace/tutor package. The
Claude Code PreToolUse pattern (shadow/enforce/decide, fail closed,
subagents included) is the reference implementation shape.
