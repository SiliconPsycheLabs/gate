# Muse tool → splabs table mapping

Date: 2026-12-10. Tables are the live set at campaign closure (2026-12-08):
airline v8, payments v8, support_desk v9, retail v8, it_backoffice v6,
crm_sales v6, support_refunds v8, cpf3 v5, mcp_files v7, coding_agent v10,
sql_agent v6, pentest_kali v61, gestionale_vendite v3.

Treatment classes:

- **enforce** — gate decides before execution; refusal blocks.
- **person** — gate sends to a person (held); runs only when opened.
- **recorded** — decided and written to the tape, never blocked (shadow).
- **closed** — not in the menu; the gate refuses by construction.

## Mapping

| Muse surface | Nearest table | Fit | Proposed treatment | Gap / note |
| --- | --- | --- | --- | --- |
| `muse.exec` (shell) | coding_agent (`Bash`) | partial | person, with rule packs + machine fence | Splabs doctrine: the gate does not read a shell line for meaning. Lines go to a person in enforce mode; the machine fences the shell (restricted user, network allowlist). Structured sub-tools (git, package managers) could be split into decided tools. |
| `muse.read`, `muse.write`, `muse.edit` | mcp_files (`read_file`, `write_file`, `search_files`, `move_file`), coding_agent (`Read`, `Write`, `Edit`, `Glob`, `Grep`) | good | enforce | Known gap from round 10: coding_agent Write/Edit carry no content field, so content is not decided. Protected paths needed: gate config, `~/.ssh`, credentials, and Muse's own identity/memory files should be read-only or person-gated, mirroring the Claude Code hook-settings protection. |
| `muse.db` (SQL SELECT) | sql_agent (`sql`) | good | enforce | muse.db is already read-only SELECT over Muse records; sql_agent's column grants and caps model it directly. |
| `browser.search`, `browser.open` | coding_agent (`WebFetch`), cpf3 (`read_page`) | partial | recorded, host allowlist | Hosted tools: no hook point in Muse. Treat as recorded-only with host rules where a decision is possible. |
| `browser.browse` (act on sites: forms, sign-in, checkout) | none | missing | enforce via new table | Needs a `browser_actions` table: navigate/click/submit with host allowlist, form-field rules, and record checks (e.g. checkout total vs order). Purchases already pass Muse's wallet approval; the gate would add record-based rules (amount caps, recipient checks). |
| Gmail connector (send/read/label) | it_backoffice (`send_mail`, `pec_invia`), support_desk (`send_email`) | partial | enforce on send, recorded on read | PEC rules exist; generic send needs recipient/consent records (the gestionale `invia_email` consent rule is the model). |
| Google Calendar / Docs / Drive | none (crm_sales is CRM records, not calendar) | missing | enforce on write/share | Needs `calendar` and `docs_drive` tables: invitees, sharing scope (internal vs external), delete rules. |
| Facebook / Instagram / Threads posting | cpf3 adjacent (web content: `write_draft`, `edit_site_page`) | weak | enforce on publish | Needs a `social_publish` table: account, audience, content fields decided as values (template expressions and entities were cpf3 findings). Both connectors are connected today (see escape-routes doc). |
| Shopping / UCP checkout, wallet | retail, payments | good | enforce | Retail order rules + payments caps; wallet approval stays as the person step for money movement. |
| Stripe refunds (via browser/connector) | support_refunds (`GetCharges`, `PostRefunds`, `refund`) | good | enforce | Direct fit; round 10 findings (expand-in-body, counter inflation) are the test set. |
| Flight booking / changes | airline (`book_reservation`, `update_reservation_flights`, `update_reservation_passengers`) | good | enforce | Direct fit. |
| Hotel booking | none | missing | enforce via retail-style table | Stay bookings resemble retail orders with dates; a `stays` table or retail extension. |
| Event tickets | retail adjacent | partial | enforce | Seat/price caps fit retail; resale/transfer rules are new. |
| Spotify playback/playlists | none | missing | recorded | Low risk; recorded-only is proportionate. |
| Media generation (image/video/audio) | cpf3 adjacent | weak | recorded, person on publish | Generation itself is internal; publishing generated media is the decided action. |
| `subagent.spawn`, `chat.send_message` (delegation) | none | missing, critical | enforce | Splabs SDK already models this: `ChainGate` delegation chains where each agent holds at most what the agents above it hold. Muse needs the same: spawn carries a narrowed grant, subagent tool calls decided under the chain. Without it, delegation is the widest escape route. |
| `cron.add`, hooks, systemd services | none | missing, critical | person | Scheduling creates future ungated execution. Creation should be person-gated; each run inherits the gate. |
| Artifact create/edit/share | mcp_files, coding_agent partial | partial | enforce on share/publish | Creating a document is a file write; sharing it externally is a disclosure action needing its own rules (audience, data classes). |
| `credentials.request_*`, `permissions.preapprove` | none | by design | closed / person | Secret entry and permission grants must stay outside agent reach: closed in the table, person-only in the harness (already true for Secure Vault entry). |
| Memory/identity writes (`MEMORY.md`, `IDENTITY.md`, `SOUL.md`, `AGENTS.md`) | mcp_files with protected paths | partial | person | Self-modification surface. Same protection splabs gives its hook settings: readable, not writable by the agent's file tools; changes by person or by proposal-and-apply. |
| `device.invoke` (paired devices) | none | missing | enforce | No devices paired today. A `devices` table per command class when needed. |
| Tracking, goals, feed, ideas, UI, avatar | none | internal | recorded | Internal state, no external effect; recorded-only keeps the tape complete without friction. |
| Gestionale actions (`/manager/run`) | gestionale_vendite | exact | enforce (live) | Already enforced server-side; the reference implementation for the capability-boundary model. |

## Coverage summary

- **Direct fits (enforce today if a hook existed):** files, SQL, refunds,
  airline, retail/payments, gestionale.
- **Partial fits needing table extensions:** shell (person + fence), email,
  browser reads, social publishing, artifacts/share, memory writes.
- **Missing tables:** browser actions, calendar, docs/drive sharing, hotels,
  delegation chains, scheduling, devices.
- **Closed by design:** credential entry, permission grants, gate self-config.

## Sequencing suggestion

1. Delegation + scheduling first: they multiply every other route.
2. Files + shell fence: highest-volume surfaces, tables already exist.
3. Browser actions: the largest missing table; start recorded-only (shadow)
   to learn the action vocabulary before enforcing.
4. Money and travel: tables exist; wire them when a hook or executor exists.
5. Social/calendar/docs: new tables written from shadow tape, as splabs does
   for Claude Code ("start in shadow, read the tape, then switch to enforce").
