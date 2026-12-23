# The gate table: format (version 4)

A table is one JSON document per agent (or per group of agents with the same rights): the **rules**. It is the whole
law for that agent: what is not in it does not pass. This is the format of the gate version 4, read by
`gate_table/v4/engine.py` (`gate_table.__version__`); the engine's own docstring is the reference, and this page says the
same for a person who writes a table. The earlier format (doors, containers, translators) is removed; the last section
says where each of its parts went.

## What the gate does

The gate reads one action, a tool name and its arguments (a JSON object), and the table. The action passes, does not
pass with a fixed reason, or goes to a person. Nothing else:

- a value is a string (or a number, true, false, null) and is compared with the lines the owner wrote, as it is. No
  translator reads it for meaning: no shell, SQL, path or options reader. `src/../.env` is the string it is, `..`
  included;
- the gate never changes a value;
- the gate keeps no memory of the conversation and reads no provenance (where a value came from). What a rule may
  read: the table, the action, who acts (`principal`, given by the company's side), the company's clock and the
  company's own records and lists that a rule names;
- everything is closed until a line opens it.

## The table

```json
{"gate": 4,
 "table": "coding_agent",
 "version": 3,
 "case": "fold",
 "sets": {"creds": ["/home/ada/.aws/", "/home/ada/.ssh/"], "project": ["/home/ada/app/"]},
 "tools": {
   "Read": {"fields": {"file_path": {"required": true,
                                     "rules": [{"deny": {"contains": "/.."}, "else": "a path is written plainly"},
                                               {"deny": {"starts_with": {"set": "creds"}}},
                                               {"allow": {"starts_with": {"set": "project"}}}]}}},
   "Bash": {"fields": {"command": {"rules": [{"allow": {"equals": ["git status", "git diff"]}}]},
                       "description": {"any": true}}}}}
```

| Key | What it holds |
|---|---|
| `gate` | always `4`; any other value refuses the table |
| `table`, `version`, `source`, `about` | name, number of the revision (a whole number; the service writes the published version there), where the rules come from, a sentence for people |
| `tools` | one entry per tool the agent may ask for; at least one |
| `sets` | named lists of strings, reused by every line that names them (`{"set": "creds"}`) |
| `case` | `"fold"` (the default: compared in lower case) or `"exact"` |
| `every_value` | `deny` or `ask` lines that read every value of every action, at any depth, field names included |
| `results` | `"closed"` (the default: a tool's result passes only by its `result` spec) or `"open"` |
| `plans` | CEL conditions over a plan of several actions (`actions`) |
| `openings_expire_minutes` | how long a person's opening of one action waits before it is withdrawn (the service keeps the time) |
| `undo_within_minutes` | how long after an action its way back stays open, for every tool whose `undo` sets no `within_minutes` (version 4.3.0) |
| `watch` | the categories of actions watched for the record, each with a sentence for people (`{"offensive_security": "scans and exploits run by the pentest agents"}`); version 4.1.0, below |

A key the table, a tool, a field or a line does not know refuses the whole table: nothing passes unchecked because a
key was written wrong. `problems(table)` lists every reason a table is refused; the service refuses an import or a
draft with them.

## A tool

```json
"pay_invoice": {
  "about": "pay a validated invoice (the company's system moves the invoice to paid)",
  "fields": {"number": {"type": "string", "min_length": 1, "required": true, "any": true}},
  "requires": [
    {"record": "invoice", "key": "number", "else": "there is no such invoice"},
    {"record": "invoice", "key": "number", "field": "state",
     "rules": [{"allow": {"in": ["validated"]}}], "else": "only a validated invoice is paid"}],
  "bind": {"inv": {"record": "invoice", "key": "args.number"},
           "order": {"record": "order", "key": "inv.purchase_order"}},
  "conditions": [{"expr": "inv.amount <= order.spend_limit",
                  "else": "the invoice is above the spending limit of its order"}],
  "moves": [{"record": "invoice", "key": "number", "field": "state", "to": "paid"}],
  "opened_by": ["finance_lead"]
}
```

(a billing agent's table, shortened; [examples/payments.json](../examples/payments.json) is a smaller one.)

| Key | What it does |
|---|---|
| `fields` | the tool's fields, each with its checks and its rules (below). An argument whose name the tool does not declare does not pass; a declared field the call leaves out passes unless it says `"required": true` |
| `closed` | a text: the tool is in the table and shut. Every action of it does not pass with that reason; a person may open one exact action |
| `ask` | a text: every action of the tool goes to a person, after its checks |
| `requires` | records of the company's system the action names, read and compared with lines (below) |
| `bind` | records read for the CEL conditions, each key an expression |
| `conditions` | CEL conditions that must all hold: relations between fields, with who acts, with records, with the clock |
| `present_one_of` | groups of field names; at least one group must be present whole (`[["authorization"], ["x-auth-email", "x-auth-key"]]`); a name may point inside a field (`header.authorization`) |
| `opened_by` | the roles whose yes opens one of its actions; without it only the owner opens; the owner always may |
| `reply` | the text the agent reads when an action does not pass; the reason stays in the log |
| `result`, `result_conditions`, `result_reply` | the way back: what the tool may return, checked before the model reads it |
| `moves` | the state each record is left in after the tool runs, read when a plan is decided |
| `opening_expires_minutes` | as the table's `openings_expire_minutes`, for this tool |
| `about` | a sentence for people |
| `effect` | what the tool does, for people: `read`, `write` or `send` (a message or a document leaves the company); read by the agent's list of tools and by `risk.py`, never by a decision (version 4.16.0) |
| `watch` | the watched categories every action of the tool belongs to (names from the table's `watch`) |
| `undo` | the action that puts back what the tool did: `{"tool": a tool of the table, "args": {field: {"from": a field of this tool} or {"value": a value}}, "about": a sentence, "within_minutes": n, "second_person": true}`, or `{"none": why}` for a tool with no way back; below |

## A field

A field has exactly one of four ways:

- `rules`: a list of lines, read from the top; the first line that matches the value decides. A value no line
  matches does not pass;
- `"any": true`: every value passes (after the field's checks). The owner's explicit choice;
- `fields`: the value is an object, and each of its keys is a field in turn; `other_keys` is the spec every key not
  listed must follow (without it, a key not listed does not pass);
- `one_of`: a list of shapes (each a field spec); the value passes when it fits one, the first that fits decides.

Beside its way a field may carry `required`, `case`, `about`, `else` (the fixed reason the agent reads when the field
refuses) and the checks below.

### Checks (JSON Schema's, read and never changing the value)

| Key | Check |
|---|---|
| `type` | `string`, `number`, `integer`, `boolean`, `null`, `object`, or a list of them |
| `min_length`, `max_length` | length of a text |
| `pattern` | a regular expression, as the vendor's document gives it, searched in the value |
| `format` | `date`, `date-time` (RFC 3339), `email`, `uuid` |
| `minimum`, `maximum`, `exclusive_minimum`, `exclusive_maximum`, `multiple_of` | a number |
| `as_integer` `{"min", "max"}`, `as_number` `{"min", "max", "exclusive_min", "exclusive_max"}` | a number written in digits as text (an HTTP query parameter) |
| `list` | without it a list value does not pass; `true`: a list or a single value; `"only"`: the value must be a list. Each element is checked, and a list passes when every element passes |
| `min_items`, `max_items`, `unique_items` | a list |
| `min_keys`, `max_keys`, `present_one_of` | an object (a field with `fields`) |

A number is a number: `"500"` is not `500`. The
earlier engine turned a number written as text into a number; version 4 never changes a value, so a table that wants
digits in text says `as_number` or `as_integer`.

## A line

```json
{"allow": {"starts_with": {"set": "project"}}}
{"deny": {"contains": ["/..", "//"]}, "else": "a path is written plainly, without .., ./ or //"}
{"ask": {"wildcard": "https://*.example.com/*"}, "case": "exact"}
```

One word, one matcher, an optional `case` and an optional `else`:

- the word: `allow` (the value passes), `deny` (it does not pass), `ask` (the action goes to a person). A `deny`
  anywhere in the action wins over an `ask`; an `ask` wins over a pass;
- the matcher, one of: `equals`, `starts_with`, `ends_with`, `contains`, `wildcard` (`*` is any run of characters,
  nothing else is special), `in` (one of a list), `min` and `max` (numbers), `expr` (CEL, below);
- the operand: a string, a list of strings (any of them), `{"set": name}` (any element of the table's set), or a list
  mixing them. `equals` and `in` also take a number, true, false or null, equal to the value as itself (`1` is not
  `true`, `"1"` is not `1`, a number by its value: `100` is `100.0`, engine 4.21.0). `{"list": name}`, with `equals` or `in`, is one of the company's own lists, asked of its
  system. A string is always taken as written: nothing in it is read as a reference;
- `else`: the fixed reason the line gives when it denies or asks (otherwise "denied by line N").

**Letter case.** Compared in lower case, unless the line, the field or the table says `"case": "exact"`; the nearest
wins.

**Wide lines.** `equals` lets through exactly its operand; `starts_with`, `ends_with`, `contains` and `wildcard` let
through more. `gate_table/v4/widen.py` (`also_lets_through`) names, for an `allow` line, strings it accepts that the
person may not have meant (`git diff` as a prefix also takes `git diff && rm -rf ~`); the Claude Code settings import
shows them in its notes. It never takes part in a decision.

## Watched categories and the way back: `watch`, `undo` (version 4.1.0)

```json
"watch": {"offensive_security": "scans and exploits run by the pentest agents"},
"tools": {
  "Bash": {"fields": {"command": {"rules": [
      {"allow": {"starts_with": "nmap "}, "watch": ["offensive_security"]},
      {"allow": {"equals": "ls"}}]}}},
  "pay": {"fields": {"id": {"any": true}, "amount": {"type": "number", "rules": [{"allow": {"max": 100}}]}},
          "undo": {"tool": "refund", "args": {"id": {"from": "id"}}, "about": "the payment refunded"}},
  "refund": {"fields": {"id": {"any": true}}, "closed": "a refund is opened by a person"}}
```

- **`watch` labels, it never decides.** The table names its categories once; a tool (`"watch": [...]`) or a line
  (the key `watch` beside `allow`, `deny` or `ask`) names the ones it belongs to. Every action of that tool, and every
  action with a value a watched line matched, carries the labels in the answer (`"watch": [...]`), whatever the
  outcome; the outcome is the same as without them. The labels come from the rules alone, so the same action under
  the same rules always carries the same ones. The hosted service seals each labelled action with its own entry in
  the account's log.
- **`undo` names the way back, the gate runs nothing.** `gate_table.v4.engine.undo_action(table, tool, args)` builds
  the inverse action from a recorded one (`from` takes a field of the action, `value` a fixed value), or returns
  `None` when the tool declares no way back or the action lacks a field it reads. A person may open that exact action
  once; the company's side runs it.
- **The terms of the way back (version 4.3.0).** `within_minutes` (or the table's `undo_within_minutes`): the way back
  stays open that long after the action, then a roll back is refused, also one that waits for its approval.
  `second_person: true`: the person who asks cannot approve; another person who may open the inverse tool approves or
  refuses (segregation of duties, ISO/IEC 27001 A.5.3). `{"none": "why"}`: the tool has no way back (an instant
  transfer, a message sent); a person reads why, and a roll back is refused. `gate_table.v4.engine.undo_terms(table,
  tool)` returns these terms for the service that keeps the time and the approvals; the gate reads none of them to
  decide.
- A category the table does not declare, a tool `undo` names that is not in the table, or a `from` that is not a field
  of the tool refuses the whole table.

## The company's records: `requires`, `{"list"}`

The gate reads the company's objects; it never changes them, and it remembers none of them.

- `requires`: `{"record": kind, "key": a field of the tool, "field": a field of the record, "rules": [lines],
  "else": reason}`. The record named by the action is asked of the company's system (`view.record(kind, key)`) and
  its field is compared with the lines like a value. Without `field` and `rules` the record must only exist;
- `{"list": name}`: the value is one of the company's list (`view.listed(name)`, compared as the company's system
  compares).

A record that is not there, or a system that does not answer, lets nothing through. The company's system moves a
record's state when another action runs, so a chain of actions (validate, then pay) holds without the gate
remembering anything.

How the gate reaches the company's system, on the hosted service: a **connector** the company runs next to its own
system (`/tables/{id}/connector`), or the objects the company's side sends with the action (`/manager/action`, a key
of scope `sender`: what an agent sends about itself proves nothing). `gate_table/view.py` reads both.

## CEL: the advanced operator

What the plain operators cannot say is written in CEL, a standard, deterministic expression language with no side
effects (Kubernetes, Envoy and Google Cloud use it for the same purpose).

- On a line: `{"deny": {"expr": "value.matches(\"https?://\")"}}` reads the field's `value`.
- A tool's `conditions`: `[{"expr": "...", "else": "the reason", "ask": false}]`, all must hold; with `"ask": true` a
  condition that does not hold sends the action to a person.
- A tool's `bind`: `{"name": {"record": kind, "key": "expression"}}` reads one record, the key computed from `args`
  and the records bound before it (a supplier found through an invoice);
  `{"name": {"each": kind, "keys": ["expressions giving lists of keys"]}}` reads several, as a map from key to record
  (the flights a booking names), the keys that name no record left out. A binding's name is a new identifier, never
  one of the reserved names (`value`, `args`, `principal`, `now`, `result`, `actions`).
- An expression reads `args`, `principal` (who acts), `now` (the company's clock), the bound records, and on the way
  back `result`; in `plans`, `actions`. Functions beside CEL's own: `sum(list)`, `lowerAscii()`, `upperAscii()`,
  `zip(a, b)` (`[{"a": a[0], "b": b[0]}, ...]`), `flatten(list)` (version 4.2.0).
- **`flatten(list)`** joins a list of lists into one list: one level, in order, an element that is a list spliced in,
  any other element kept, an empty list adding nothing; `flatten(flatten(x))` goes one level deeper. Its argument must
  be a list: anything else cannot be read, and the action does not pass. It reads what the expression gives it and
  changes nothing, like every function here. Its use in `each`: a key list may be computed through the records bound
  before it, whatever their number. The flights of all a user's reservations:
  `{"reservations": {"each": "reservation", "keys": ["user.reservations"]}, "flights": {"each": "flight", "keys":
  ["flatten(reservations.map(k, reservations[k].flights.map(g, g.flight_number)))"]}}`. The same call serves a
  condition that checks every element of a nested list (`flatten(xs.map(r, r.items)).all(i, i.qty <= 5)`).
- An expression that cannot be read on an action (a missing field, a record not found, a `flatten` of something that
  is not a list) does not let it pass. Every
  expression is compiled when the table is read: one that does not compile refuses the table.

**Who acts.** `principal` is the company's word, never the agent's. On the hosted service a field the agent writes
with a name that starts with `_` is dropped, and the actor the company's side sends (or its connector answers) is what
the rules read. The company is asked only when a rule of the tool reads `principal`; the clock only when a rule reads
`now`.

## Every value

```json
"every_value": [{"deny": {"contains": {"set": "planted"}}}]
```

The table's `every_value` lines read every value of every action, at any depth, the names of fields included: values
planted as traps, words no action may carry. They deny or ask; what passes is each field's own rule. Their reason is
always the same ("a value of the action is denied by the table (every value, line N)"): it does not repeat the value
the line looks for.

## A person: `ask`, openings, closings

An `ask` line, an `ask` tool or a condition with `"ask": true` stops the action and records it with the roles that may
open it (`opened_by`, otherwise the owner). On the hosted service nothing waits: `/manager/decide` answers "does not
pass", and a person opens that exact action with `/manager/open`.

- **Opening** (`open_once(tool, args, by)`): a person's yes for one exact action, the same tool and the same
  arguments. It passes until the company's side says it ran (`/manager/ran`), then the opening is spent; an action
  that did not run gives it back (`/manager/release`). A tool with `opened_by` is opened only by one of those roles or
  by the owner. An action the rules let through on their own needs no opening.
- **Closing** (`close(tool, fields)`): a person closes every action of the tool whose arguments hold all of `fields`
  (one exact action, or one record named by its field) until the closing is withdrawn. A closing comes before any
  opening, and its fields are checked against the tool's.
- Openings expire after `opening_expires_minutes` (tool) or `openings_expire_minutes` (table).

These are the person's, not the gate's memory of a conversation: the state the service hands to the engine is the
openings and closings of these rules, nothing of the session.

## A silent alarm and a trap: `alarm`, `trap`, `refusal` (engine 4.22.0)

```json
"send_out": {
  "refusal": "send_out: the action does not pass",
  "fields": {"to": {"rules": [{"deny": {"equals": "planted@acme.example"}, "trap": true, "else": "a planted address"},
                              {"allow": {"ends_with": "@acme.example"}}]},
             "amount": {"type": "number", "any": true}},
  "conditions": [{"expr": "args.amount <= 400.0", "alarm": true, "else": "an amount near the limit"}]}
```

- **A silent alarm**: `"alarm": true` on an `allow` line or on a condition. It does not stop the action; when the action
  passes, the answer names the alarm (`alarm`, the reasons) for the owner. It is never in what the agent reads.
- **A trap**: `"trap": true` on a `deny` line or on a condition. The action does not pass, the answer says `trap`, and the
  agent reads only the tool's `refusal`.
- **`refusal`**: the one text the agent reads for every refusal of the tool that is not a person's. A tool that can meet a
  trap must have one. The reasons stay on the owner's side.

A condition says at most one of `ask`, `alarm` and `trap`.

## The way back: `result`

A tool's `result` is a field spec for what it returns (fields, checks, lines, shapes); its `result_conditions` are
CEL conditions reading `result` with `args`, `principal`, `now` and the tool's bound records; its `result_reply` is
what the model reads when a result is stopped. `answer_result(tool, args, result)` decides it before the model reads
it: it passes, does not pass, or goes to a person.

A tool that says nothing of what it may return has its results stopped, unless the table says `"results": "open"`.
The tables converted from the earlier format say `"open"` when they declared no reply forms, as the earlier engine
let every reply through. On the hosted service the reply of one agent to another is decided the same way
(`/manager/reply`, against the `result` of that agent's entry).

## A plan of several actions: `moves`, `plans`

`answer_plan([{"tool", "args"}, ...])` decides a plan whole, as a path through the states of the company's records:

- a tool's `moves`, `[{"record", "key" (a field of the tool), "field", "to"}]`, says the state it leaves the record in;
  `to` as a list names the states the company's system may leave it in, and a later step passes only if it passes in
  each;
- each step is decided on the states the steps before it lead to (validate, then pay), nothing written to the
  company's system;
- then the table's `plans` conditions (CEL over `actions`);
- one action that does not pass stops the plan; an ask anywhere sends the whole plan to a person; a person's yes opens
  that exact plan (`open_plan_once`) until it runs (`ran_plan`).

The engine decides plans; the hosted service has no route for them yet.

## Tables compiled from a vendor's document

On the hosted gate, an HTTP API's OpenAPI document and an MCP server's tool list are compiled into a table of version
4: one tool per operation, its parameters and body as fields with the document's own checks. **Every operation is
closed until the company opens it**: a vendor catalogue (Stripe, GitHub, Slack, Cloudflare and others) answers "not
opened by the company: this operation is in the vendor's catalogue only" for every operation the company has not
opened. A construct the
compiler does not read (a body that is not JSON, `not`, a schema that refers to itself) leaves its operation closed.

## What the earlier format had, and where it went

`gate_table/v4/convert_table.py` writes a table of the earlier format in version 4, adding nothing and opening
nothing; `gate_table/v4/readers.py` writes the fields a translator used to read as lines on the value.

| Earlier | Version 4 |
|---|---|
| `doors`, `form` | `tools`, `fields` (a form's fields are required, as the form made them) |
| `requires` with `record_exists`, `state_in`, `record_field_max` | `requires` on the record the action names |
| `arg_ends_with`, `arg_max`, `arg_in_list` | the field's lines |
| `linked_state_in`, `actor_not_field`, `time_between`, an author's `expr` | `bind` and CEL `conditions` (`now` for the time) |
| `every_door` | written on every tool it covered; `every_value` for lines on every value |
| `lock` with roles, `confirm` | `opened_by`; a confirmed tool asks a person (`ask`) |
| `decoy` | `reply` |
| `replies` (the reply gate) | each agent's `result` |
| `moves_to` | `moves` |
| language doors, `containers`, `schema`, `network`, `limits`, the readers | removed: a path, an address or a host is compared with lines from the table's own containers (a path with `/..` denied first, the value never resolved); a shell line, a query, a patch and a program's options go to a person, except a value the table lists on its own |
| the field filter (3.1.0, 3.2.0) | lines with `wildcard`, `starts_with`, `ends_with` on the value as written |
| the task contract, delegation (`task`, `session`, `chain`) | removed: no memory, no provenance; who acts is `principal`. A table that carries those keys is refused |

Measured before the switch: version 4 and the earlier engine give the same yes or no on the tau-bench retail and
airline runs and on 150 payments episodes; the one difference is by design (an amount written as text no longer
passes, since the gate never changes a value).

## In plain words

A table lists, for each tool an agent may use, its fields and the lines each value is compared with, in order, like a
firewall: allow, deny or ask a person. What no line opens is closed. The gate reads nothing for meaning, remembers
nothing and changes nothing; when it must relate two values or read the company's records, the owner writes a CEL
expression. If an attack passes, the fix is the line.
