# splabs-openclaw-gate

An OpenClaw plugin that sends every tool call an agent is about to make to the gate, before it runs. The gate reads
a table of rules and answers in one of two ways: the call passes, or it does not and the agent reads the rule's fixed
reason. Nothing probabilistic decides: the same call under the same rules always gets the same answer. Every
decision goes on the gate's tape, where the console shows the count.

## Install

From a checkout (until the package is published):

```bash
openclaw plugins install --link ./splabs_gate/openclaw_plugin
```

Then configure it in `openclaw.json`:

```json5
{
  plugins: {
    entries: {
      "splabs-gate": {
        enabled: true,
        config: {
          token: "psa_gate_...",          // the agent key from the gate console
          table: "openclaw_starter",      // the rules table this agent works under
          mode: "shadow"                  // shadow first; enforce once the table fits
        }
      }
    }
  }
}
```

Every setting can also come from the environment: `GATE_URL`, `GATE_TOKEN`, `GATE_TABLE`, `GATE_AGENT`, `GATE_MODE`,
`GATE_ON_DENY`, `GATE_PRINCIPAL` (JSON), `GATE_TIMEOUT_MS`.

| Setting | Default | Meaning |
|---|---|---|
| `url` | `https://splabs.io` | where the gate is |
| `token` | | the agent key |
| `table` | | the rules table |
| `agent` | OpenClaw's agent id | the name on the tape |
| `mode` | `shadow` | `shadow` records and never blocks; `enforce` blocks what does not pass |
| `onDeny` | `block` | `block`, or `ask`: a call that does not pass becomes an OpenClaw approval request for the owner |
| `principal` | | whose calls these are, e.g. `{"tenant": "acme"}`; set by the owner, a value the model writes is dropped |
| `timeoutMs` | `10000` | how long to wait for the gate (at most 14000, under OpenClaw's 15 s hook budget) |
| `sendResults` | `false` | send what a passed call returned (first 4000 characters) to the gate |

## Local mode: no server, no key

`splabs-gate init` (the `splabs-gate` package, which ships this plugin) installs this plugin with `--link` and sets it to
local mode:

```json5
{ plugins: { entries: { "splabs-gate": { enabled: true, config: { local: true, python: "/path/to/python" } } } } }
```

In local mode nothing leaves the machine. Each call is decided by
`python -m splabs_gate.local hook --agent openclaw`, with the tables and the mode in `~/.splabs-gate`:

- the starter table above, plus the machine's folders: `read`, `write` and `edit` by their `path`, `apply_patch` file
  by file, and `exec` with `elevated` closed;
- a call that does not pass is blocked in `enforce` and `decide`;
- a permission rule's `ask` becomes an approval request for the owner;
- if the decider cannot run, the call is blocked when `~/.splabs-gate/config.toml` says `enforce` or `decide`, and
  runs in `shadow`.

`url`, `token`, `table`, `mode` and `onDeny` are not used in local mode. `gateHome` changes the folder
(default `~/.splabs-gate`).

## What is sent

For each tool call: the table name, the OpenClaw session key, the agent name, the tool name and its parameters as
`{"arguments": <params>}`. After a passed call: `ran` (or `release` when it ended in error), with the result only when
`sendResults` is on.

## Fail closed

In `enforce` mode a call never runs without an answer. An unreachable gate, a timeout, a missing key or table, or an
answer that is not a decision blocks the call with a reason that says so. OpenClaw itself also blocks a call when a
`before_tool_call` handler throws or times out. In `shadow` mode the same failures let the call run.

## The starter table

`tables/openclaw_starter.json` covers OpenClaw's built-in tools. Import it in the gate console and start in `shadow`
mode. It:

- closes `gateway` and `plugins`: the agent cannot change the gateway's configuration or install, disable or remove
  plugins (this one included);
- refuses `exec` with `elevated: true` (a command outside the sandbox is the owner's);
- lets `web_fetch` and `browser` open only `http://` and `https://` addresses;
- records every other built-in tool.

A tool the table does not name does not pass. Plugin and MCP tools are not in the starter table: in `shadow` mode they
show on the tape as calls that would not pass, which is the list of doors to add. Rules about what matters to a
business (who a message may go to, which sites the agent may reach, which amounts it may move) are written in the
console for that business.

## Limits of this version

- In remote mode the gate runs on the server, so it does not read local file paths or shell commands against the
  agent's own disk. The starter table records `exec`, `read` and `write`; OpenClaw's sandbox and exec approvals
  still apply to them. Local mode reads the paths on the machine.
- OpenClaw's documentation does not name the path field of `read`, `write` and `edit`; local mode reads `path`, then
  `file_path`.
- OpenClaw gives each `before_tool_call` handler the original parameters. If another plugin rewrites the parameters,
  the gate decided on the original ones.
- Tested against OpenClaw's plugin SDK 2026.11.13 (`definePluginEntry`, `api.on`) and its documented hook contract,
  with unit tests and a local HTTP server; not yet inside a running OpenClaw gateway.

## Tests

```bash
node --test test/*.test.js
```

The starter table is tested with the gate engine (`test_openclaw_starter_table.py`, in the tests of the package).
