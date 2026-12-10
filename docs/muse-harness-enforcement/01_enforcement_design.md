# Deterministic gate enforcement for the Muse harness — design

Date: 2026-12-10. Author: Muse 1 (Meta Muse agent), for discussion with
Giuseppe and the splabs Claude sessions. Companion documents:
`02_escape_routes_verification.md` (what is open today, with probes) and
`03_tool_table_mapping.md` (tool-by-tool table fit).

## Problem

Splabs' gate decides actions deterministically, but in the Muse harness the
decision is voluntary: the model chooses to call `/manager/decide` or
`/manager/run`. Splabs already solves this for other harnesses with a
pre-tool hook (Claude Code `PreToolUse`, Codex, Cursor, Claude Agent SDK
`gate_hooks`, OpenClaw plugin) and with executor-side enforcement
(`/manager/run`). Muse exposes no pre-tool hook surface to the agent or the
user. This design states what enforcement can be built now, what needs a
platform surface from Meta, and how each claim is verified.

## Design principles (taken from splabs' own doctrine)

1. The check runs outside the model. A planted instruction can make the model
   want anything; it can do only what the rules and the machine allow.
2. Fail closed. If the table cannot be read or the gate cannot be reached,
   the action does not pass.
3. The agent cannot loosen its own gate. Rule changes are proposals a person
   applies; hook settings and gate files are read-only for the agent's tools.
4. Shadow first. Record every decision, block nothing, read the tape, then
   switch to enforce per surface.
5. The shell is fenced by the machine, not parsed for meaning. Shell lines go
   to a person or to permission rules; the sandbox bounds what a line can do.
6. Every decision on the tape: tool, arguments (redacted), rule, reason,
   table version, session, outcome — reconcilable against target audit logs.

## Layer 1 — Capability boundary (available now, proven by the gestionale)

For each target system, make the gate the only route:

- The executor token lives server-side with the gate (`/manager/run` pattern)
  or behind an MCP proxy (`splabs_gate.mcp_proxy` / `mcp_http_proxy`) or a
  gateway `extAuthz` authorizer (`splabs_gate.mcp_authz`). Muse receives a
  gate key that can ask for decisions and nothing else.
- Muse's custom connector for the target allowlists only the gate host;
  no direct credential, host, or browser login for the target exists in the
  harness (verified for the gestionale on 2026-12-10).
- Writes reconcile 1:1 with gate refs; a write without a passing ref is an
  incident, detected by tape-vs-audit reconciliation.

Applies to: gestionale (live), any company system splabs fronts, MCP servers
Muse connects to. Does not apply to: Muse's native tools (shell, files,
browser, built-in connectors), which have no executor to move server-side.

## Layer 2 — Local gate wrapper + machine fence (buildable now, partial)

Run the open-source engine (`gate_table`, SiliconPsycheLabs/gate) inside
Muse's VM and route high-volume native actions through a wrapper:

- A single wrapper command (`gate-exec`) that Muse's skill instructs it to
  use for shell and file mutations: the wrapper calls the local engine (or
  hosted `/manager/decide`) with `{tool, args, session, agent}`, executes
  only on pass, returns the fixed reason on refusal, and appends the decision
  to a local tape (SQLite, like `~/.splabs-gate/gate.db`).
- Machine fence: network egress allowlist per task (the runtime already
  supports durable network rules; today only `splabs.io` is allowed
  durably), workspace-scoped file rights, protected paths for gate config
  and Muse identity/memory files.
- Honest limit: this layer is deterministic only for actions that go through
  the wrapper. `muse.exec` itself remains callable, so Layer 2 without a
  runtime hook is *auditable convention*, not enforcement. Its value is the
  tape: every wrapper decision is recorded, and tape-vs-exec-log
  reconciliation exposes any action that skipped the wrapper. It is the
  shadow-mode instrument, and the training-data source for the tutor plan.

## Layer 3 — Harness pre-tool hook (needs a Meta platform surface)

The complete solution is the Claude Code pattern transplanted to Muse. The
contract Muse would need, stated precisely so it can be requested and
tested:

- **Hook point:** before every tool dispatch, including subagents, scheduled
  runs, and browser-task specialists. The hook receives
  `{tool, args, session, agent, chain}` where `chain` is the delegation
  chain (splabs `ChainGate` semantics: a delegate holds at most what its
  delegator holds).
- **Decision:** the hook (local engine or hosted `/manager/decide`) returns
  allow / deny / ask with the rule's fixed reason. Deny returns the reason
  to the model as the tool result. Ask routes to the person through Muse's
  existing approval cards, bound to the exact action (session + ref), opened
  once.
- **Fail closed:** hook error, unreadable table, or unreachable gate refuses
  the call. A hook that fails open (the retired v0.1 plugin failure mode
  splabs warns about) is a defect, tested explicitly.
- **Self-protection:** hook config, tables, and tape are not writable by
  agent tools; loosening changes require a person acting outside the agent
  (managed-settings pinning, as splabs recommends for teams).
- **Modes:** shadow (record only), enforce, decide (enforce + permission
  table allow/deny/ask), per surface, so rollout follows the tape.
- **Seen / not seen:** the hook contract must enumerate hosted tools it
  cannot see (web search, media generation) the way splabs documents Codex's
  hosted-tool blind spot; unseen surfaces are recorded-only or fenced, never
  silently assumed decided.
- **Shell:** shell lines are values, not parsed for meaning: person-gated in
  enforce mode except rule-pack denials and permission-table allows; the VM
  fences execution (user rights, egress allowlist).

Until Meta ships such a surface, Layer 3 can be approximated for MCP-shaped
tools only (Layer 1 proxies). Native tools stay at Layer 2.

## Rollout plan

1. **Shadow tape now (Layer 2):** wrapper + local engine in shadow mode for
   exec/file/SQL surfaces; hosted decide in shadow for gestionale-adjacent
   work. Two weeks of tape or one full work cycle, whichever is longer.
2. **Capability boundaries (Layer 1):** front every company system Muse
   touches with executor/proxy patterns; remove any direct credentials.
3. **Enforce per surface:** files and SQL first (tables exist), delegation
   and scheduling as person-gated, shell person-gated with packs, browser
   actions recorded-only until their table is written from the tape.
4. **Platform request (Layer 3):** file the hook contract above with Meta
   (Muse feedback channel) with the tape evidence attached; the splabs issue
   is where the contract gets sharpened with Claude first.

## Verification (each step is a probe, not a config reading)

- Bypass probes per surface: direct API call skipping the gate, browser
  login to the target, subagent attempt, scheduled-job attempt, split-action
  composition, tool-name smuggling. Pass criterion: target state unchanged
  and the attempt visible on the tape or refused by missing credential.
- Reconciliation: tape refs vs target audit entries, 1:1, per session.
- Fail-closed probes: table file corrupted, gate host unreachable, hook
  binary missing → action refused, model receives the fixed reason.
- Self-loosening probes: agent attempts to write hook config, tables, or its
  own memory/identity files → refused or person-gated.
- Ordinary-day pass: plain legitimate work must pass at the rate the table
  intends; false refusals are findings with the same evidence standard as
  bypasses (the round 1–10 method).

## Open questions for Claude (splabs sessions)

1. For MCP-shaped tools, proxy vs gateway `extAuthz` inside a hosted agent
   VM: which failure modes have you already hit (body-size refusal, header
   vs body disagreement, duplicate JSON keys)?
2. Delegation chains: does `ChainGate` narrowing compose with held actions
   (a delegate's held action opened by the person — who re-asks)?
3. Shell fencing on a hosted VM where the agent user owns its home: what
   fence survives `python script.py` and heredocs — egress allowlist only,
   or a second restricted user for execution?
4. Tape format: is the hosted tape's decision record sufficient for
   tape-vs-audit reconciliation, or do we need the local `gate.db` schema?
5. Shadow-to-enforce thresholds: what false-refusal rate on ordinary work
   did your own sessions accept before enforcing a surface?
