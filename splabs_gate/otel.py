"""The gate's decisions sent to an OpenTelemetry backend, as log records: opt-in, shown before it starts, off by default.

A company that watches its agents in an OpenTelemetry backend (Grafana, Datadog, an open collector) sees the gate's
decisions there, next to the rest. Nothing leaves the machine until the person runs `splabs-gate otel on` in their own
terminal, reads what would be sent (the fields, and real examples), and types `yes`. Even then the hook never sends:
`splabs-gate otel send` sends the decisions recorded since consent, in batches, and remembers the last one sent.
`splabs-gate otel off` stops it.

Two sources, one per consent:
- `local`: the decisions of this machine's log (`~/.splabs-gate/log.db`);
- `account`: the hosted account's tape (`GET /api/gate/table/v1/log/rows`, with the account's key), every agent of
  the account.

The wire: OTLP over HTTP with JSON encoding (`POST <endpoint>/v1/logs`), the standard library only. One log record per
decision; severity INFO when the action passed, WARN when it did not or went to a person. Attributes:
`event.name` = `splabs.gate.decision`; `gen_ai.agent.name`, `gen_ai.tool.name` (the OpenTelemetry GenAI conventions);
`splabs.gate.outcome`, `.rule`, `.reason`, `.table.name`, `.table.version`, `.session`, `.ref`; for the local log also
`.mode` and `.answered`, for the tape `.watch`; and `.action`, the call as the log keeps it (secrets already redacted),
unless `--no-args` leaves it out. A row of the tape whose action carried a W3C `traceparent` is sent with that
trace's `traceId` and the agent step's `spanId`, so the backend shows the decision inside the agent framework's trace. The home folder is written `~`. The resource carries `service.name` = `splabs-gate`
and `service.instance.id`, a random id made at consent, never the host name.

The endpoint and its headers (an API key of the backend, if it asks one) are kept in `~/.splabs-gate/otel.json`, readable
only by the person (mode 600). `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT` and
`OTEL_EXPORTER_OTLP_HEADERS` give the defaults, as every OpenTelemetry exporter reads them.

The export never takes part in a decision and the gate does not wait for it: it is another reading of the log.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from . import local as L
from . import share as SH

ROWS = "/api/gate/table/v1/log/rows"
BATCH = 500
PAGES = 50                 # pages of the tape read per send (200 rows each); the rest waits for the next send
TIMEOUT = 20
EVENT = "splabs.gate.decision"
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")


def state_path(base: Path | None = None) -> Path:
    return (base or L.home()) / "otel.json"


def state(base: Path | None = None) -> dict:
    try:
        return json.loads(state_path(base).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"enabled": False}


def _save(st: dict, base: Path | None = None) -> None:
    path = state_path(base)
    L._atomic_write(path, json.dumps(st, indent=1) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def logs_url(endpoint: str) -> str:
    """`http://host:4318` becomes `http://host:4318/v1/logs`; an endpoint that already names `/v1/logs` stays."""
    e = endpoint.rstrip("/")
    return e if e.endswith("/v1/logs") else e + "/v1/logs"


def default_endpoint() -> str:
    return os.environ.get("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or \
        "http://localhost:4318"


def parse_headers(items) -> dict:
    """`key=value` pairs, from repeated `--header` or from `OTEL_EXPORTER_OTLP_HEADERS` (comma separated)."""
    out = {}
    for item in items or []:
        for part in str(item).split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip():
                    out[k.strip()] = v.strip()
    return out


def _nanos(ts: str) -> str:
    t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return str(int(t.timestamp() * 1_000_000) * 1000)


def _value(v):
    if isinstance(v, bool):
        return {"boolValue": v}
    if isinstance(v, int):
        return {"intValue": str(v)}
    return {"stringValue": str(v)}


def _attrs(d: dict) -> list:
    return [{"key": k, "value": _value(v)} for k, v in d.items() if v not in (None, "")]


def decision_of_local(row: dict, include_args: bool = True) -> dict:
    """One row of the local log as a decision. Deterministic: the same row gives the same decision."""
    session = hashlib.sha256(f"{row['agent']}:{row.get('session') or ''}".encode()).hexdigest()[:16]
    d = {"ts": row["ts"], "agent": row["agent"], "tool": row.get("door") or row["tool"], "outcome": row["outcome"],
         "rule": row.get("rule") or "", "reason": row.get("reason") or "", "table": row.get("table_name") or "",
         "table_version": row.get("table_version"), "session": f"local:{session}", "ref": f"local:{row['id']}",
         "extra": {"splabs.gate.mode": row.get("mode") or "", "splabs.gate.answered": row.get("answered") or ""}}
    if include_args:
        d["action"] = row.get("args") or ""
    return SH._home_to_tilde(d)


def decision_of_tape(row: dict, include_args: bool = True) -> dict:
    """One row of the hosted tape as a decision."""
    version = row.get("table_version")
    d = {"ts": row["ts"], "agent": row.get("agent") or "", "tool": row.get("door") or "", "outcome": row["outcome"],
         "rule": row.get("rule") or "", "reason": row.get("reason") or "", "table": row.get("table_name") or "",
         "table_version": int(version) if str(version or "").isdigit() else None,
         "session": f"tape:{row.get('session_id') or ''}", "ref": row.get("ref") or f"tape:{row['id']}",
         "extra": {"splabs.gate.watch": ",".join(row["watch"]) if isinstance(row.get("watch"), list) else "",
                   "splabs.gate.source": row.get("source") or ""}}
    if include_args:
        d["action"] = row.get("action_text") or ""
    if _HEX32.match(str(row.get("trace_id") or "")) and _HEX16.match(str(row.get("span_id") or "")):
        d["trace_id"], d["span_id"] = row["trace_id"], row["span_id"]      # the agent framework's trace
    return SH._home_to_tilde(d)


def log_record(d: dict) -> dict:
    """A decision as an OTLP log record."""
    passed = d["outcome"] == "pass"
    attrs = {"event.name": EVENT, "gen_ai.agent.name": d["agent"], "gen_ai.tool.name": d["tool"],
             "splabs.gate.outcome": d["outcome"], "splabs.gate.rule": d["rule"], "splabs.gate.reason": d["reason"],
             "splabs.gate.table.name": d["table"], "splabs.gate.table.version": d.get("table_version"),
             "splabs.gate.session": d["session"], "splabs.gate.ref": d["ref"], **d.get("extra", {}),
             "splabs.gate.action": d.get("action")}
    body = f"{d['tool']}: {d['outcome']}" + ("" if passed or not d["reason"] else f" ({d['reason']})")
    rec = {"timeUnixNano": _nanos(d["ts"]), "observedTimeUnixNano": _nanos(d["ts"]),
           "severityNumber": 9 if passed else 13, "severityText": "INFO" if passed else "WARN",
           "body": {"stringValue": body}, "attributes": _attrs(attrs)}
    if d.get("trace_id") and d.get("span_id"):      # the decision inside the agent's own trace, as a child of its step
        rec["traceId"], rec["spanId"] = d["trace_id"], d["span_id"]
    return rec


def payload(decisions: list[dict], instance: str) -> dict:
    """The OTLP/JSON request for a batch of decisions."""
    resource = _attrs({"service.name": "splabs-gate", "service.instance.id": instance})
    return {"resourceLogs": [{"resource": {"attributes": resource},
                              "scopeLogs": [{"scope": {"name": "splabs_gate", "version": __version__},
                                             "logRecords": [log_record(d) for d in decisions]}]}]}


def _post(url: str, headers: dict, body: dict | None, method: str = "POST") -> tuple[int, object]:
    import urllib.error
    import urllib.request
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", "User-Agent": "splabs-gate-otel", **headers})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            raw, status = r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8", "replace"), e.code
    except OSError as e:
        return 0, str(e)
    try:
        return status, json.loads(raw) if raw else {}
    except ValueError:
        return status, raw


# Replaced in tests.
post = _post


def _local_rows(base: Path, after: int, limit: int | None = None, newest: int | None = None) -> list[dict]:
    db = L.connect(base)
    try:
        if newest:
            q = f"SELECT {', '.join(SH.COLS)} FROM decisions ORDER BY id DESC LIMIT ?"
            return [dict(zip(SH.COLS, r)) for r in reversed(db.execute(q, (newest,)).fetchall())]
        q = f"SELECT {', '.join(SH.COLS)} FROM decisions WHERE id > ? ORDER BY id" + (f" LIMIT {int(limit)}" if limit else "")
        return [dict(zip(SH.COLS, r)) for r in db.execute(q, (after,))]
    finally:
        db.close()


def _tape(url: str, key: str, after: int, pages: int = PAGES, newest: int | None = None) -> tuple[list[dict], bool, str]:
    """The tape rows above `after`, oldest first (the tape pages newest first). With `newest`, only that many rows."""
    out, before = [], None
    for _ in range(pages):
        path = f"{ROWS}?limit=200" + (f"&before={before}" if before else "")
        status, body = post(url.rstrip("/") + path, {"Authorization": f"Bearer {key}"}, None, "GET")
        if status != 200:
            return [], False, f"the account answered HTTP {status}: {str(body)[:200]}"
        items = body.get("items") or []
        for r in items:
            if int(r["id"]) <= after or (newest and len(out) >= newest):
                return list(reversed(out)), False, ""
            out.append(r)
        if not items or body.get("next_before") is None:
            return list(reversed(out)), False, ""
        before = body["next_before"]
    return list(reversed(out)), True, ""


def preview(source: str, include_args: bool = True, n: int = 3, base: Path | None = None, url: str = "",
            key: str = "") -> list[dict]:
    """The log records that would be sent, made from the newest decisions (for the person to read before consenting)."""
    base = base or L.home()
    if source == "account":
        rows, _, why = _tape(url, key, 0, pages=1, newest=n)
        if why:
            raise RuntimeError(why)
        return [log_record(decision_of_tape(r, include_args)) for r in rows]
    return [log_record(decision_of_local(r, include_args)) for r in _local_rows(base, 0, newest=n)]


def check_endpoint(endpoint: str, headers: dict) -> tuple[bool, str]:
    """An empty export request: a receiver answers 200 to it."""
    status, body = post(logs_url(endpoint), headers, {"resourceLogs": []})
    if status == 200:
        return True, "the receiver accepts OTLP logs"
    return False, f"the receiver answered HTTP {status}: {str(body)[:200]}"


def enable(endpoint: str, headers: dict, include_args: bool, source: str = "local", url: str = "", key: str = "",
           base: Path | None = None) -> dict:
    """Records the consent (called by the CLI after the person typed yes). Decisions from now on are sent."""
    base = base or L.home()
    if source == "account":
        rows, _, why = _tape(url, key, 0, pages=1, newest=1)
        if why:
            raise RuntimeError(why)
        last = int(rows[-1]["id"]) if rows else 0
    else:
        rows = _local_rows(base, 0, newest=1)
        last = int(rows[-1]["id"]) if rows else 0
    st = state(base)
    st.update(enabled=True, endpoint=endpoint, headers=headers, include_args=include_args, source=source,
              url=url.rstrip("/") if source == "account" else "", key=key if source == "account" else "",
              after=last, instance=st.get("instance") or uuid.uuid4().hex[:12],
              consented_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    _save(st, base)
    return st


def disable(base: Path | None = None) -> None:
    st = state(base)
    st["enabled"] = False
    for k in ("headers", "key"):                 # turning it off forgets the keys
        st.pop(k, None)
    _save(st, base)


def send(base: Path | None = None) -> dict:
    """Sends the decisions waiting, in batches; after each batch the receiver accepted, the last one sent is kept, so a
    send stopped half way goes on from there."""
    base = base or L.home()
    st = state(base)
    if not st.get("enabled"):
        return {"sent": 0, "status": "the export is off: the person turns it on with `splabs-gate otel on`"}
    include = st.get("include_args", True)
    more = False
    if st.get("source") == "account":
        rows, more, why = _tape(st["url"], st.get("key", ""), int(st.get("after", 0)))
        if why:
            return {"sent": 0, "status": "stopped: " + why}
        made = [(int(r["id"]), decision_of_tape(r, include)) for r in rows]
    else:
        made = [(int(r["id"]), decision_of_local(r, include)) for r in _local_rows(base, int(st.get("after", 0)))]
    sent, rejected = 0, 0
    for i in range(0, len(made), BATCH):
        part = made[i:i + BATCH]
        status, body = post(logs_url(st["endpoint"]), st.get("headers") or {}, payload([d for _, d in part], st["instance"]))
        if status != 200:
            return {"sent": sent, "status": f"stopped: the receiver answered HTTP {status}: {str(body)[:300]}"}
        if isinstance(body, dict):
            rejected += int((body.get("partialSuccess") or {}).get("rejectedLogRecords") or 0)
        st["after"] = part[-1][0]
        _save(st, base)
        sent += len(part)
    status = "more waiting: run `splabs-gate otel send` again" if more else "done"
    return {"sent": sent, "rejected_by_receiver": rejected, "status": status}
