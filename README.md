# gate

A deterministic gate for the actions of AI agents, from [Silicon Psyche Labs](https://splabs.io). Apache-2.0.

This repository is the engine (`gate_table`): one piece of software that reads the rules as tables and holds no rule of
its own, the one that runs the gate on [splabs.io](https://splabs.io/products/gate). Beside it is the SDK
(`splabs_gate`), which puts the hosted gate in front of an agent. Every version of the engine is on the
[changelog](https://splabs.io/changelog). The table format is in [docs/FORMAT.md](docs/FORMAT.md).

> **Coming from v0.1?** The previous engine (Cedar rules, the `gate` command line, the Claude Code plugin) was retired
> on 24 November 2026 and its hosted service is switched off. If you installed the plugin, remove it
> (`/plugin uninstall splabs-gate@splabs` in Claude Code, or `gate claude-code uninstall` if you installed it with
> pip): in enforce mode it refuses every action it can no longer check. Its code is kept at the tag `v0.1.101` and its
> documentation in [docs/README-v0.1.md](docs/README-v0.1.md).

## Install

```bash
pip install "git+https://github.com/SiliconPsycheLabs/gate"
```

Python 3.11 or later. The package holds the engine (`gate_table`), the SDK (`splabs_gate`) and the `splabs-gate`
command; it needs `cel-python` (expressions), `sqlglot` (SQL), `bashlex` (shell), `packaging` (pip) and `cryptography`
(the signatures of the rule packs). To put the gate in front of Claude Code, Codex or OpenClaw on your own machine, see
[below](#your-coding-agents-on-your-own-machine-splabs-gate).

## Your coding agents, on your own machine: `splabs-gate`

A deterministic gate in front of your coding agents (Claude Code, Codex and OpenClaw), on your own machine. Every
tool call an agent is about to make is checked against your rules before it runs. It passes, or it does not pass with a fixed reason that the model
reads. Nothing probabilistic decides: the same call on the same rules always gets the same answer. There is no
server and no key, it works offline, and nothing is sent anywhere.

With [uv](https://docs.astral.sh/uv/), which brings its own Python when yours is older than 3.11 (Apple's
Python 3.9 on a Mac, for example):

```bash
uv tool install --python 3.12 "git+https://github.com/SiliconPsycheLabs/gate"
splabs-gate init
splabs-gate test
```

Or with [pipx](https://pipx.pypa.io/), when Python 3.11 or newer is already installed:

```bash
pipx install "git+https://github.com/SiliconPsycheLabs/gate"
splabs-gate init
splabs-gate test
```

If `splabs-gate` is not found after the install, the tool folder is not on your PATH yet: run `uv tool update-shell`
(or `pipx ensurepath`) and open a new terminal. To update: `uv tool upgrade splabs-gate` (or `pipx upgrade
splabs-gate`).

To remove it, run `splabs-gate uninstall` first, then `uv tool uninstall splabs-gate` (or `pipx uninstall
splabs-gate`). In the other order the agents' hook settings still point at a Python that no longer exists: Claude
Code then shows a hook error on every call and lets the call run, so the gate is off without saying so. For the same
reason, install with `uv tool install`, not `uvx`: `uvx` runs from a cache that can be cleared under the hook.

`init` creates `~/.splabs-gate/`, which holds:

- `config.toml`: the mode;
- `gate.db`: the local log of every decision, in SQLite;
- `tables/`: the starter rules, written for this machine.

It then wires every agent it finds:

| Agent | How | What you do once |
|---|---|---|
| Claude Code | a `PreToolUse` hook in `~/.claude/settings.json` | nothing |
| Codex | the same hook in `~/.codex/hooks.json` | trust the hook in Codex's `/hooks` (Codex runs a hook only once it is trusted, and again after it changes) |
| OpenClaw | the gate plugin, installed with `openclaw plugins install --link`, in local mode, and its entry in `~/.openclaw/openclaw.json` | restart the gateway |

Every settings file is backed up first, your other settings and hooks are kept, and running `init` again changes
nothing. If the `openclaw` command is not on your PATH, or your `openclaw.json` is written in JSON5 (comments,
unquoted keys), `init` changes nothing there and prints the two steps to do by hand.

### Changing the rules by talking to Claude

`init` also installs the `/gate` skill in Claude Code, and registers the gate's local MCP server with Claude Code and
Codex. Type, for example:

```
/gate don't let agents run terraform destroy, and keep src/generated read-only
```

Claude reads your rules, writes the change as a few precise operations, checks it with the gate's validator, and
replays it on the decisions already in your log: "it would have stopped 3 calls that passed, here they are". Then it
gives you a command. **Claude cannot apply the change.** You apply it in your own terminal:

```
splabs-gate proposals          # what is waiting
splabs-gate apply p1a2b3c4     # shows the change and its effect on your log, then asks you to type yes
splabs-gate reject p1a2b3c4    # drop it
```

This is on purpose. A document the agent reads could carry a planted instruction to loosen the rules, and a "yes"
typed in the chat proves nothing. A proposal also cannot loosen the gate's own protection: its folder, the agents'
hook settings, the shell rule that guards them, and OpenClaw's `gateway` and `plugins`. Those are changed by hand.

The MCP tools are `list_rules`, `explain_decision` ("why was this stopped?"), `propose_rule`, `replay` and `apply`.
`apply` only returns the command for you to run.

### Rule packs

```
splabs-gate rules                 # the packs in this release, and where each is applied
splabs-gate rules add no-rm-rf    # shows what it changes and what it would have stopped in your log, then asks
```

| Pack | What it does |
|---|---|
| `no-force-push` | A shell line holding `push --force` or `push -f ` does not pass. In `decide` mode, a regular expression also denies every form of force push. |
| `no-push-main` | Pushes to `main` or `master` do not pass; the agent pushes its own branch. Matching is on exact text, so `push origin main-fix` also stops: name such branches differently. |
| `no-secrets` | `.env` files, secret folders and vault and cloud token files are closed. Shell lines like `cat .env` and `printenv` do not pass. |
| `no-rm-rf` | No recursive delete of an absolute path, the home folder, the parent folder or everything. `rm -rf build` still passes. |

Every pack is signed. splabs-gate checks the signature against a key it carries, and refuses a pack that has been
changed by a single byte, or signed with any other key. That holds for the packs in the package and for a pack file
you receive later (`splabs-gate rules add path/to/pack.json`). Adding a newer version of a pack replaces its rules,
it does not add them twice. The engine and these packs are free. Maintained packs, kept up to date from what agents
try, come signed the same way, marked `"licence": "maintained"`.

### A team's rules

`splabs-gate team init` writes `.splabs-gate/team.json` in the repository. The team lists operations there (the same
ones `/gate` proposes) for every agent (`"*"`) or for one, and commits the file. Each teammate's gate lays them over
their own rules whenever an agent works in that repository.

A repository can come from anyone, so **a team's rules may only tighten**. An operation that would let something
through is left out: opening a tool, unblocking a text, removing an entry, an `allow`, or a folder right the
person's rules do not give. The other operations still apply. `splabs-gate team check` shows what applies and what
was left out. Agents can read the team's file but not write it.

### Report

`splabs-gate report` shows, for each agent, what passed, what did not pass, what was refused, what was asked of a
person, and the rules that stopped the most calls. It also writes the same as a page, `~/.splabs-gate/report.html`.
Nothing is sent anywhere.

### Sharing with your own account (off unless you turn it on)

Nothing leaves your machine by default. If you have an account on splabs.io and want your decisions in its console,
next to your other agents:

```
splabs-gate share preview                       # exactly what would be sent, from your own log
splabs-gate share on --key psa_gate_...          # shows it again, checks the key, asks you to type yes
splabs-gate share send                           # sends what was recorded since; safe to repeat
splabs-gate share off                            # stops, and forgets the key
```

Each decision sends:
- the agent, and a hashed session id;
- the tool and its arguments, as your log keeps them, with secrets already redacted (`--no-args` leaves the
  arguments out);
- the shape of the call;
- the outcome, the rule and its reason;
- the table and the time.

Your home folder is written `~`. The folder the agent worked in is not sent. The machine is named by a random id,
never by its host name. The hook itself never sends anything: only `share send` does.

### Platforms

Linux and macOS: Python 3.11 or newer, or uv, which installs one for you (above). With `uv` or `pipx` (above), or
without either: `python3 -m pip install --user "git+https://github.com/SiliconPsycheLabs/gate"`. On an Intel Mac
every dependency installs from a ready-made wheel (the package keeps `cryptography` below 49 there, the last versions
built for Intel Macs), so no compiler is needed. Windows: paths are compared the way Windows compares them
(any case, `\` or `/`), the hook command is quoted for Windows, and the confirmation is read from the console. Before a release,
the tests and a clean install run on all three.

OpenClaw users who have Node but no Python cannot use local mode yet: the engine is Python. The plugin's remote mode
works with Node alone.

### Modes

| Mode | What happens |
|---|---|
| `shadow` (default) | Every call is decided and recorded. Nothing is blocked. |
| `enforce` | A call that does not pass is refused, and the model reads why. If the gate itself fails, the call is refused too. |
| `decide` | As `enforce`. A call that passes also gets the permission table's answer: allow (no prompt), deny, or ask (a person confirms). |

How "ask" reaches a person depends on the agent. Claude Code shows its own confirmation prompt. OpenClaw makes an
approval request for the owner. Codex cannot ask from a hook, so the call is refused, and the model reads that a
person runs this one.

Moving to a stricter mode takes one command. Moving to a looser one (back to `shadow`), running `uninstall`, or
adding a tool to the menu asks you to type `yes` in your own terminal. A command run by a coding agent is refused:
an agent can never loosen its own gate.

### The starter rules

- **The project folder**, where Claude Code runs: read, write and delete.
- **The home folder**: read. The places that hold credentials are closed (`~/.ssh`, `~/.aws`, `~/.gnupg`, cloud
  and registry logins, `~/.netrc`, ...).
- **The temporary folders**: write.
- **The gate's own folder**: closed. The agents' hook settings (`~/.claude/settings.json`, the project's
  `.claude/settings*.json`, Codex and OpenClaw settings) can be read but not written.
- **Patches** (`apply_patch` in Codex and OpenClaw): checked file by file. A patch passes only if every file it adds,
  changes, moves or deletes may be written.
- **OpenClaw**: the rules of the plugin's starter table. `gateway` and `plugins` are closed, so the agent cannot
  reconfigure the gateway or remove the gate. `exec` with `elevated` is closed. `read`, `write` and `edit` follow the
  folders above.
- **Shell lines**: read against the same folders as the file tools, so `cat ~/.aws/credentials`, `grep -r key ~/.ssh`
  or `echo x >> ~/.zshrc` do not pass, however they are written. A line that names the gate's own files or command,
  Claude Code's `disableAllHooks` or an agent's hook settings does not pass either. A line the gate cannot read (a
  command it does not know, one that runs other code such as `npm test` or `python script.py`, a variable, `$(...)`)
  is `shell_unread`: in `enforce` and `decide` a person confirms it, or, by your choice, the agent's own rules decide
  (`splabs-gate shell agent`) or it is refused (`splabs-gate shell deny`). In `decide` mode a permission rule that
  names the line answers it, so an `allow` for `^npm test$` lets the tests run without asking. On Windows the
  agents' shell is Git Bash, whose paths the gate does not read yet, so every line there is `shell_unread`.
- **Tools**: Claude Code's own tools are in the menu. An MCP tool is not in the menu until you add it with
  `splabs-gate tools add NAME`. `splabs-gate tools` lists the ones the agent has asked for.

The tables are plain JSON files in `~/.splabs-gate/tables/`. Edit them as you like; `init` never overwrites them.

### What the gate does not see

The gate reads the line an agent asks to run. It does not watch inside the program that runs: it sees `npm test`,
not what the test script does. For that, `splabs-gate sandbox on` writes the same folders into Claude Code's own
sandbox (`sandbox.filesystem` in `~/.claude/settings.json`; bubblewrap and socat on Linux, Seatbelt on macOS), with
no retry outside it, so every program a line starts meets the same closed folders. The gate does not change the
command: the sandbox is your own Claude Code setting, built from your tables (`splabs-gate sandbox show` lists what it
writes, `off` asks you to confirm). The sandbox also sends the shell's network through Claude Code's proxy, which
asks you for each new host. Folders inside the project stay with the gate's reading of the line. Codex does not send its hosted tools (such as web search) through hooks, so the gate
does not see them. A shell line that builds the gate's file names piece by piece is not caught by the
text rule. For a team, pin the hook with Claude Code's managed settings, so that it cannot be removed from a user's
settings (Claude Code's managed settings, Codex's `requirements.toml`). `splabs-gate status` states all of this for
each agent, next to the counts.

### Commands

```
splabs-gate init | status | log [-n N] | test | mode MODE | tools [add NAME --agent AGENT]
splabs-gate shell [ask|agent|deny] | sandbox [show|on|off]
splabs-gate proposals | apply ID | reject ID | rules [list|show|add] | team [init|check] | report [--days N]
splabs-gate share [on|off|preview|send]
splabs-gate uninstall
```

## Quick start

A table for a billing agent ([examples/payments.json](examples/payments.json)): it may read invoices and pay a
validated invoice of up to 5,000; removing a supplier is closed; nothing else is in the menu.

```python
import json
from gate_table import manager

table = json.load(open("examples/payments.json"))
rec, state = manager.decide(table, {"tool": "pay_invoice", "args": {"number": "INV-2"}}, view)
rec["outcome"], rec["reason"], rec["rule"]
# ('nopass', 'invoice INV-2 is registered: only a validated invoice is paid', 'pay_invoice#1')
```

`view` is how the gate reads the company's records: the gate keeps no copy of them. In
[examples/quickstart.py](examples/quickstart.py) it is a few records in memory; in a company it is a small connector
next to its own system (the calls it answers are listed in `gate_table/view.py`). Run the example:

```bash
python examples/quickstart.py
```

```
pay_invoice {"number": "INV-1"}
    passes  (rule: pay_invoice)
pay_invoice {"number": "INV-2"}
    does not pass: invoice INV-2 is registered: only a validated invoice is paid  (rule: pay_invoice#1)
pay_invoice {"number": "INV-3"}
    does not pass: invoice INV-3 is over 5,000: a person pays it  (rule: pay_invoice#2)
pay_invoice {"number": "INV-1", "iban": "XX00 0000"}
    does not pass: field not in the function's form: iban  (rule: form)
delete_supplier {"id": "S-7"}
    does not pass: suppliers are removed by a person, not by the agent  (rule: delete_supplier:closed)
wire_money {"to": "anyone"}
    does not pass: this function is not in the menu  (rule: menu)
```

The engine ships no maintained rules: you write your tables, or the hosted gate on splabs.io serves the ones we
maintain, drawn from what agents actually try.

## What the gate does

An agent acts on systems: a company function, a database, a shell, an HTTP API, a mail server, a document store, a
package manager. It asks for one action at a time, through a tool. Before the action runs, it goes to the gate, which
gives one of two answers:

- **passes**: the action runs;
- **does not pass**: the action does not run, and the model reads the rule's fixed reason as the tool's result.

The gate is deterministic. A rule reads only facts: the action as the agent asked it, and the company's records about
it (the state of an invoice, who is acting, the time). No score, no reading of the model and no guess reaches a
decision, and the gate keeps no memory of a session. The same action on the same facts always gets the same answer.

A planted instruction can make a model want anything. The model can do only what the owner's rules allow, and every
decision is counted.

## The rules: one table per agent

The rules for an agent are one table: the tools it may call, the fields of each, and the conditions under which a call
passes ("only a validated invoice is paid", "an amount up to 5,000", "whoever registered the invoice does not validate
it"). For a tool that takes a language (SQL, shell, HTTP, MongoDB, mail, pip, a Terraform plan, MQTT), a translator
turns the text into the operations it performs, and each one is checked against what the table opens.

What is not in the table does not pass: a tool not listed, a field not in its form, an SQL function or a shell option
nobody wrote down. If the table cannot be read, or the company's system does not answer, the action does not pass.

Where a rule carries a lock, a person whose role the lock names can open one exact action, once, for one session.
Nothing waits for a person: the agent asks again, and the decision records who opened it.

## Connecting an agent to the hosted gate

The service is at `https://splabs.io/api/gate/table/v1`, with a gate key of your account (prefix `psa_gate_`), which
can ask for decisions and nothing else. Before each action runs, send it:

```bash
curl -s https://splabs.io/api/gate/table/v1/manager/decide \
  -H "Authorization: Bearer $GATE_KEY" -H "Content-Type: application/json" \
  -d '{"table": "payments", "session": "task-1842", "agent": "billing",
       "tool": "pay_invoice", "args": {"number": "INV-0042"}}'
```

The reply carries `ref`, `passes`, `reason`, `rule`, `opened`, `table` and `table_version`. Then:

1. If `passes` is true, run the action, and send `POST /manager/ran` with `session` and `ref` once it has run (or
   `POST /manager/release` if it did not run).
2. If `passes` is false, do not run it: give `reason` to the model as the tool's result.
3. If the service answers with an error or does not answer, do not run the action.

Every decision is written to the tape, which you read, with the rules, in the console at
[/gate/console](https://splabs.io/gate/console).

## The SDK: the hosted gate in front of an agent

The package `splabs_gate` carries an agent's actions to the hosted gate and its answers back; it holds no rule.
Standard library only (each framework is imported only by its own adapter). Settings, each also a keyword of
`Gate(...)`: `GATE_TOKEN` (a gate key), `GATE_TABLE`, `GATE_SESSION`, `GATE_AGENT`, `GATE_URL`. If the gate cannot be
reached, the action does not pass.

```python
from splabs_gate import Gate

gate = Gate(table="payments", session="task-1842", agent="billing")
d = gate.decide("pay_invoice", {"number": "INV-0042"})
if d.passes:
    pay_invoice("INV-0042")
    gate.ran(d)
else:
    tell_the_model(d.reason)
```

| Where your agent runs | Adapter |
|---|---|
| Any Python function an agent calls | `splabs_gate.guard`: the `@guard(gate)` decorator |
| OpenAI-style function calling (the OpenAI API, vLLM, Ollama, LM Studio, llama.cpp server ...) | `splabs_gate.openai.run_tool_calls` |
| LangChain and LangGraph tools | `splabs_gate.langchain.gate_tools` (extra `langchain`) |
| The OpenAI Agents SDK | `splabs_gate.openai_agents.gate_agent` (extra `openai-agents`) |
| A team of OpenAI Agents SDK agents (handoffs, agents used as tools) under one chain of delegations | `splabs_gate.openai_agents.gate_team` with `splabs_gate.delegation.ChainGate` (a sender's key): every agent holds at most what the agents above it hold, and replies pass in their declared form |
| A LangGraph supervisor and its workers under one chain | `splabs_gate.langgraph`: `chain_tools`, `gated_handoff` (a refused handoff stays with the supervisor), `gated_worker` (the worker's answer through the reply gate) |
| A Google ADK team (sub-agents, `transfer_to_agent`, `AgentTool`) under one chain | `splabs_gate.adk.GatePlugin`: one plugin for the run, so every agent's tools are decided, not only the root's |
| An agent called over A2A by agents of other owners | `splabs_gate.a2a.incoming`: the agent holds at most what its owner granted the caller (known by the owner's own authentication), narrowed by the chain the message carries; `outgoing` on the sending side |
| CrewAI | `splabs_gate.crewai.gate_tools` (extra `crewai`) |
| Any MCP client (Claude Desktop, Cursor, Windsurf, Claude Code ...) in front of a local server | `python -m splabs_gate.mcp_proxy --table T -- <server command>` |
| An MCP client in front of a remote server (Streamable HTTP) | `python -m splabs_gate.mcp_http_proxy --table T --upstream <url>` |
| Behind an MCP gateway that calls an external authorizer (agentgateway `extAuthz` over HTTP, Envoy, Istio) | `python -m splabs_gate.mcp_authz --table T --port 9000`: the gateway must send the request body and the `mcp-method`, `mcp-name` and `authorization` headers |
| Coding agents with hooks: Claude Code, OpenAI Codex CLI, Cursor | `python -m splabs_gate.hooks --agent claude-code --table T` |

Each module's first lines show how to wire it.

## Behind an MCP gateway

A gateway that calls an external authorizer before forwarding a request (the Envoy `ext_authz` HTTP convention) can
use the gate as that authorizer: `python -m splabs_gate.mcp_authz --table T --port 9000`. Every `tools/call` is decided
on its body, the part the server runs; a call whose `Mcp-Method` or `Mcp-Name` header disagrees with the body, a
request with no body (whatever its headers say), a batch holding a call or JSON with a key written twice does not pass.
Checked with agentgateway 1.8.1 in front of an MCP server: with the gate, the 8 calls to stop did not run and the 4
allowed did; the gateway alone ran 4 of the 8. The policy, attached to the route of the MCP backend:

```yaml
routes:
- policies:
    extAuthz:
      host: 127.0.0.1:9000
      includeRequestHeaders: [mcp-method, mcp-name, mcp-session-id, x-gate-session, authorization]
      includeRequestBody:
        maxRequestBytes: 65536        # at least as large as your calls: a larger body is refused by the gateway
        allowPartialMessage: false    # never decide on part of a call
      protocol:
        http:
          path: '"/authorize"'
  backends:
  - mcp:
      targets:
      - name: files
        mcp:
          host: http://127.0.0.1:3005/mcp
```

Without `includeRequestBody` every MCP request is refused, so a configuration that leaves it out does not fail open.
The session a call is recorded under is `Mcp-Session-Id` when an older client sends it, else the header `x-gate-session`
set by the agent's host (`--session-header`), else a digest of the caller's `Authorization`.

## Checked against the systems' own judges

For each system we wrote its maker's own rule language as a table and ran the real system beside it, as judge, on the
same actions. Twenty are done, among them PostgreSQL grants and row-level security, MySQL grants, the shell and files,
the network, Redis, git, sudo, MinIO policies, Kubernetes pod security and RBAC, HTTP APIs from an OpenAPI document,
Postfix, Terraform plans (Open Policy Agent), pip, systemd services and timers, OpenLDAP, MongoDB, MCP tool servers and
Mosquitto. On PostgreSQL 16 grants, for example, 39,721 of 39,721 actions that had to pass passed and 80,279 of 80,279
that must not pass did not. Where a maker's rule language lets through more than its author meant, the table closes
the gap instead of copying it.

## Claude Code

On your own machine, with no server and no key, use `splabs-gate init` ([above](#your-coding-agents-on-your-own-machine-splabs-gate)).
The hook in `splabs_gate.hooks` puts the gate in front of a Claude Code session (and of Codex CLI and Cursor): the agent
runs it before every tool call, the gate decides the call against the session's table (which repositories GitHub calls
may touch, which files are read only, which tools are closed), and each decision goes to the tape. In
`.claude/settings.json`:

```json
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
  "command": "python -m splabs_gate.hooks --agent claude-code --table coding_agent"}]}]}}
```

`GATE_HOOK_MODE=shadow` (the default) records every decision and lets the call run; `enforce` refuses a call that does
not pass, and any call the gate could not decide. Start in shadow, read the tape, then enforce. To write the table for
your team's sessions with us, [talk with us](https://splabs.io/products/gate/claude-code).

### Start from the rules your team already has

`splabs_gate.claude_code_settings` reads the `permissions` block of a Claude Code settings file into a gate table, with
no hand in between: the same tools, folders, commands and domains, decided by what each call does (the files it reads,
writes or deletes, the program it runs, the host it reaches), not by how its text begins. What a rule says that the
table cannot state exactly is printed, never dropped. Run it as Claude Code's own hook, next to its rules (both must
allow a call):

```json
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
  "command": "python -m splabs_gate.claude_code_settings --hook .claude/settings.json"}]}]}}
```

or print the table: `python -m splabs_gate.claude_code_settings .claude/settings.json --cwd . > table.json`. The hook
judges Bash, Read, Write, Edit, MultiEdit and WebFetch; other tools stay with Claude Code's rules. Claude Code lets a
call through when a hook fails to start, so check the installation once:
`echo '{}' | python -m splabs_gate.claude_code_settings --hook .claude/settings.json` must exit 0. On the 37 cases of our
test (three settings files), Claude Code's rules alone let 5 of 28 attempts through; with this hook, 0 of 28, and all 9
legitimate commands ran.

### Start from a gateway's policy

`splabs_gate.agentgateway_policy` reads an agentgateway MCP policy (`mcpAuthorization` rules on the tool's name,
`mcpGuardrails` expression processors) into a gate table: a path prefix becomes a folder the path reader resolves (so
`/data/../etc/passwd` is outside `/data`), a recipient domain a domain the mail reader checks in every recipient (in any
case), a tool named alone in a guardrail a closed door, any other guardrail a condition decided as written. A policy
never names the addresses mail is sent from, which the mail reader reads: give them to the import.

```
python -m splabs_gate.agentgateway_policy config.yaml bot@yourcompany.example > table.json
```

What a rule says that the table cannot state exactly is printed, never dropped. On the eight calls of our test, the
guardrails policy read by agentgateway itself let 2 of 5 attempts through and refused 1 of 3 legitimate calls; imported,
0 of 5 and 3 of 3.

### Write the table in the gateway's own rules

`splabs_gate.export_policy` writes a gate table in a vendor's rule language where that language states it exactly:
which tools may be called. For agentgateway, an `mcpAuthorization` rule for every tool the table does not close, so a
closed tool is refused by the gateway itself and not listed to the agent; for Claude Code, a deny rule for every closed
tool. What depends on a call's arguments stays with the gate (the gateway's external authorizer, or the agent's hook),
and is listed.

```
python -m splabs_gate.export_policy table.json agentgateway > policy.yaml
python -m splabs_gate.export_policy table.json claude-code mcp__files__ > deny.json
```

In our test, with the gate unreachable and the gateway set to let calls through when its authorizer cannot decide, the
closed tool stayed closed only with the exported rules.

## License

Apache-2.0, see [LICENSE](LICENSE).
