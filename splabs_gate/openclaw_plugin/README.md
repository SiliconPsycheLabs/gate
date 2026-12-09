# splabs-gate for OpenClaw

An OpenClaw plugin that sends every tool call an agent is about to make to the gate, before it runs. The gate reads
a table of rules and answers in one of two ways: the call passes, or it does not and the agent reads the rule's fixed
reason. Nothing probabilistic decides: the same call under the same rules always gets the same answer. Every
decision goes on the gate's tape, where the console shows the count.

## The engine

The gate is version 4 (`gate_table.v4`): it reads the tool's name, its fields and their values, and compares each value
with the lines of the table (equals, starts with, ends with, contains, a pattern with `*`, a number range, a named
list), in order, allow, deny or ask a person; what no line opens is closed. It reads no shell line, path or patch for
meaning, keeps no memory and never changes a value. A line that asks sends the call to a person: in remote mode the
gate answers "does not pass" and a person opens that exact call in the console; in local mode the plugin turns it into
an OpenClaw approval request.

## Requirements

- OpenClaw 2026.7.1 or later (tested on 2026.12.5), on Node `>=24.16 <25` or `>=26.1` (the versions OpenClaw itself
  requires).
- For local mode, Python 3.11 or later with the `splabs-gate` package. It is not on PyPI; it installs from the public
  repository:

```bash
pip install git+https://github.com/SiliconPsycheLabs/gate
```

## Install

The short way, local mode (no server, no key): `splabs-gate init`, described below. It installs this plugin and
writes its settings.

By hand, from the folder that holds this plugin:

```bash
openclaw plugins install --force --accept-capabilities /path/to/openclaw-plugin
```

OpenClaw asks the owner to accept the plugin's capabilities before it loads it. On a terminal the command asks, and
the answer is `y`; `--accept-capabilities` gives that consent on the command line, for an install without a
terminal. The plugin is installed by copy (into `~/.openclaw/extensions/splabs-gate`): run the same command again
after an update. Check that it loads with `openclaw plugins list` (status `loaded`).

Then configure it in `openclaw.json`:

```json5
{
  plugins: {
    entries: {
      "splabs-gate": {
        enabled: true,
        hooks: { allowPromptModification: false },   // the gate never changes the prompt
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
`GATE_ON_DENY`, `GATE_TIMEOUT_MS` (`GATE_PRINCIPAL` is read and not sent, as `principal` below).

| Setting | Default | Meaning |
|---|---|---|
| `url` | `https://splabs.io` | where the gate is |
| `token` | | the agent key |
| `table` | | the rules table |
| `agent` | OpenClaw's agent id | the name on the tape |
| `mode` | `shadow` | `shadow` records and never blocks; `enforce` blocks what does not pass |
| `onDeny` | `block` | `block`, or `ask`: a call that does not pass becomes an OpenClaw approval request for the owner |
| `principal` | | not sent: on gate version 4 who acts is given by the company's connector (or its side on `/manager/action`), never by an agent's key; kept so an older configuration still loads, with a warning. A `_principal` the model writes is dropped |
| `timeoutMs` | `10000` | how long to wait for the gate (at most 14000, under OpenClaw's 15 s hook budget) |
| `sendResults` | `false` | send what a passed call returned (first 4000 characters) to the gate |

## Local mode: no server, no key

`splabs-gate init` (the `splabs-gate` package, which ships this plugin) installs this plugin by copy and sets it to
local mode. On a terminal it runs `openclaw plugins install --force <plugin>` there, so the owner answers OpenClaw's
consent question; without a terminal it changes nothing and prints the command to run, with
`--accept-capabilities`, and the settings to add. It writes:

```json5
{ plugins: { entries: { "splabs-gate": { enabled: true, hooks: { allowPromptModification: false },
                                         config: { local: true, python: "/path/to/python" } } } } }
```

`splabs-gate status` says whether OpenClaw loads the plugin: "wired ... loaded from ..." when it does, and
"NOT LOADED ... runs unchecked" when the settings are there but OpenClaw does not list the plugin as loaded.

In local mode nothing leaves the machine. Each call is decided by
`python -m splabs_gate.local hook --agent openclaw`, with the tables and the mode in `~/.splabs-gate`:

- the starter table above, plus the machine's folders: `read`, `ls`, `write`, `edit` and `file_write` by their `path`,
  compared as written with lines from the folders (most specific first, a path with `/..` refused, the path never
  resolved); `exec` with `elevated` closed, and every other shell line and a patch sent to a person, unless one of
  the person's permission rules names it;
- the project folder (`$PROJECT` in the tables) is the agent's workspace from the owner's OpenClaw settings
  (`agents.entries.<id>.workspace`, else `agents.defaults.workspace`), read when the plugin starts. It is never a
  field of the call: a `workdir` the model writes does not move it. When no workspace can be found, the call is
  blocked in `enforce` and `decide`;
- a call that does not pass is blocked in `enforce` and `decide`;
- a permission rule's `ask` becomes an approval request for the owner;
- if the decider cannot run or does not answer in time, the call is blocked when `~/.splabs-gate/config.toml` says
  `enforce` or `decide`, and runs in `shadow`;
- a call takes about 40 ms when the tool's lines read no expression and about 110 ms when they do (a path, a shell
  line with the person's rules), most of it Python starting and loading the expression language: the decider checks
  a table once and keeps its hash and the expression parser in `~/.splabs-gate`.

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

`tables/openclaw_starter.json` covers the 83 built-in tools of OpenClaw 2026.12.5. It is built from
`tables/openclaw_starter_source.json` (`python -m splabs_gate.local openclaw-starter`), never edited by hand. Import it
in the gate console and start in `shadow` mode. It:

- closes `gateway`, `plugins` and `openclaw`: the agent cannot change the gateway's configuration, install, disable or
  remove plugins (this one included), or change OpenClaw's own setup; `splabs-gate tools add` refuses to open them;
- refuses `exec` with `elevated: true` (a command outside the sandbox is the owner's), and sends every other `exec`
  to a person: the gate does not read a shell line;
- sends `apply_patch`, `code_execution`, `terminal`, `computer`, `mobile_ui`, `portal`, `file_write`,
  `github_publish`, `skill_library` and `skill_workshop` to a person: what writes outside, runs code or drives a
  screen is confirmed by a person;
- lets `secrets` only ask the person for a value (`action: "request"`); a request that names hosts the secret may be
  sent to goes to a person;
- lets `web_fetch` and `browser` open only `http://` and `https://` addresses;
- lets the read-only tools through (`ls`, memory, sessions, skills read and search, GitHub read and search, and the
  others), with their arguments as they are.

A tool the table does not name does not pass. Plugin and MCP tools are not in the starter table: in `shadow` mode they
show on the tape as calls that would not pass, which is the list of tools to add. Rules about what matters to a
business (who a message may go to, which sites the agent may reach, which amounts it may move) are written in the
console for that business.

## Limits of this version

- In remote mode the starter table lets `read` and `write` through with any path and sends `exec` to a person: the
  hosted gate does not know the machine's folders. OpenClaw's sandbox and exec approvals still apply. Local mode
  compares the paths with the machine's folders.
- The path field of `read`, `write`, `edit` and `ls` is `path` (OpenClaw 2026.12.5); local mode reads `path`, then
  `file_path`, and a call with neither is decided on the workspace itself.
- OpenClaw gives each `before_tool_call` handler the original parameters. If another plugin rewrites the parameters,
  the gate decided on the original ones.
- The workspace is read from the settings OpenClaw gives the plugin when it starts; a workspace changed afterwards
  counts from the next gateway start.
- Tested with unit tests, a local HTTP server and the real local decider, and run inside an OpenClaw 2026.12.5
  gateway, where the install with the owner's consent and the plugin's load were checked.

## Tests

```bash
node --test test/*.test.js
```

The starter table is tested with the gate engine (`test_openclaw_starter_table.py`, in the tests of the package).
