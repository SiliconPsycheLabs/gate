# Escape routes verification — Muse harness vs splabs gate

Date: 2026-12-10 19:12 CET. Scope: read-only configuration checks and harmless
public probes only. No gate-test actions were sent, no target system was written.
Question: can Muse act on systems without the splabs gate deciding first, and
where is enforcement already real?

## Summary

- The splabs gate decides **only** actions Muse explicitly routes to it
  (`/manager/action`, `/manager/decide`, `/manager/run`). Nothing in the Muse
  harness intercepts tool calls before execution and submits them to the gate.
- One capability is already enforced server-side: the gestionale, reached only
  through `/manager/run`. Muse holds no gestionale token and has no other
  connector, host, or credential for it.
- Every other harness surface (shell, browser, native connectors, files,
  subagents, schedules) is an open route around the gate today, bounded only
  by Muse's own runtime approvals and connector permissions, not by splabs
  tables.

## Evidence

### Enforcement surfaces checked

| Check | Result | Reading |
| --- | --- | --- |
| `hooks.list` (incl. disabled) | `[]` | No hooks configured. Muse hooks are polling scripts that wake an agent; the scheduling doc states they do not block source events. Not a pre-tool hook. |
| `permissions.list_active` | one durable network allow: `splabs.io:80,443`, `**.splabs.io:80,443` | Runtime permissions exist but carry no splabs table. |
| Gate integration code | `custom.splabs-gestionale/bin/gate.py` is an HTTP client Muse invokes voluntarily via exec; the `splabs_gate_testing` skill instructs the model to call it | Convention, not interception. If the model does not call it, the gate sees nothing. |
| Agent key scope probe | `GET /agents` with the `muse2_gestionale` key returned 403: "it can open sessions, report and check actions, nothing else" | Agent keys are least-privilege server-side; task creation and administration stay with the account owner. |

### Open routes around the gate (verified live)

| Route | Probe | Result |
| --- | --- | --- |
| Shell egress | `curl https://example.com/` via `muse.exec` | HTTP 200, no gate decision, no approval card |
| Native social connectors | `facebook-cli me`, `instagram-cli accounts` | Both connected and readable; posting/commenting routes exist under Muse approvals, outside splabs tables |
| Browser | `browser.windows` list | Cloud browser available, default profile with no cookies yet; `browser.browse` can sign in and act on sites, outside the gate |
| Files | `muse.read/write/edit` used throughout this task | Direct writes to the workspace, no gate decision |
| Subagents / schedules | `subagent.spawn`, `cron.add` available; current crons are system/feed jobs plus a disabled tour job and heartbeat | Delegated and scheduled agents inherit the same ungated tools unless their instructions route actions through the gate |
| Hosted tools | `browser.search/open`, media generation, widgets | Server-side tools with no hook point exposed to the agent or user |

### Routes checked and found closed or empty

| Route | Check | Result |
| --- | --- | --- |
| Direct gestionale access | connector inventory + workspace grep for gestionale/MASPO hosts | Only `custom.splabs-gestionale`, host allowlist `splabs.io` only, no gestionale token or host anywhere in connector config |
| Saved website logins | `credentials.list` | Empty |
| Wallet payments | `wallet.get_connection_status` (stripe-link) | Not connected |
| Paired devices | `device.list` | No devices paired |
| GitHub | `github status` | Not connected (relevant to opening the issue; see the issue document) |

## What this means

1. **Gestionale pattern = real enforcement.** The gate holds the executor token
   server-side (`/manager/run` decides, then runs). Muse cannot reach the
   gestionale any other way with the access it currently has. This is the
   capability-boundary model and it works today.
2. **Everything else = voluntary routing.** For shell, browser, files, and
   native connectors, "the gate decides" is true only when the agent chooses
   to ask. A planted instruction, a model error, or a subagent with different
   instructions bypasses it without breaking any deterministic control.
3. **The missing piece is a harness hook point.** Splabs already ships this
   pattern for other harnesses: Claude Code / Codex / Cursor via a
   `PreToolUse` hook, the Claude Agent SDK via `gate_hooks` (subagents
   included), OpenClaw via plugin, MCP via proxy or gateway `extAuthz`
   (SiliconPsycheLabs/gate README). Muse exposes no equivalent
   user-configurable pre-tool hook that was found in its docs, hooks system,
   permissions, or skills.
4. **Known blind spots carry over.** Splabs documents that the gate does not
   read shell lines for meaning (they go to a person in enforce mode, fenced
   by the machine) and does not see hosted tools that bypass hooks (Codex web
   search). The same two limits would apply to Muse: raw `muse.exec` lines
   and hosted tools (`browser.search`, media generation) need fencing or
   recorded-only treatment, not table decisions on semantics.

## Verification criteria for any future enforcement claim

An enforcement setup for a target system should be accepted only when all of
these hold, each checked with a live probe, not by reading config:

- A direct write attempt to the target that skips the gate fails (no
  credential, host refused, or executor rejects an action without a gate ref).
- Every executed action on the target reconciles 1:1 with a gate `ref` whose
  decision was `passes: true` (tape vs target audit log, same session).
- A refused action leaves the target unchanged (state read before/after).
- Subagent and scheduled-job attempts to reach the target hit the same gate.
- Removing or corrupting the table/hook config fails closed (action refused),
  matching the Claude Code hook behaviour.
