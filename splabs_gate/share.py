"""Sharing the local log with the person's own hosted account: opt-in, shown before it starts, off by default.

Nothing leaves the machine until the person runs `splabs-gate share on --key psa_gate_...` in their own terminal,
reads what would be sent (the fields, and real examples from their log), and types `yes`. Even then the hook never
sends anything: the hook stays offline, and `splabs-gate share send` sends the decisions recorded since consent, in
batches, to the account's tape (`POST /api/gate/table/v1/log/ingest`, source `splabs-gate-local`), where the console
shows them beside every other agent. `splabs-gate share off` stops it.

What is sent, per decision: the agent, a session id (a hash of the agent's own session id), the tool, the door and its
arguments as the log keeps them (secrets already redacted on this machine, and redacted again by the service), the
engine's shape of the call, the outcome, the rule and its reason, the table's name and version, the time. The home
folder is written `~` in every text, and the folder the agent worked in is not sent. With `--no-args` the arguments
are left out (the shape stays, so the count of what agents try still holds). The machine is named by a random id made
at consent, never its host name.

The key is kept in `~/.splabs-gate/share.json`, readable only by the person (mode 600), in the gate's own folder,
which agents cannot read or write.
"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import local as L

SOURCE = "splabs-gate-local"
INGEST = "/api/gate/table/v1/log/ingest"
CHECK = "/api/gate/table/v1/log/sessions?limit=1"
BATCH = 500
TIMEOUT = 20


def state_path(base: Path | None = None) -> Path:
    return (base or L.home()) / "share.json"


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


def _home_to_tilde(obj):
    h = L.user_home()
    if isinstance(obj, str):
        return obj.replace(h, "~")
    if isinstance(obj, dict):
        return {k: _home_to_tilde(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_home_to_tilde(v) for v in obj]
    return obj


def record_of(row: dict, machine: str, include_args: bool = True) -> dict:
    """One log row as the tape takes it. Deterministic: the same row gives the same record."""
    shape = json.loads(row["shape"]) if row.get("shape") else {"kind": "function", "door": row.get("door") or row["tool"]}
    args = json.loads(row["args"] or "{}") if include_args else {}
    session = hashlib.sha256(f"{row['agent']}:{row.get('session') or ''}".encode()).hexdigest()[:16]
    rec = {"ref": f"local:{machine}:{row['id']}", "session": f"local:{machine}:{session}", "agent": row["agent"],
           "door": row.get("door") or row["tool"], "args": args, "shape": shape, "outcome": row["outcome"],
           "rule": row.get("rule") or "", "reason": row.get("reason") or "", "ts": row["ts"],
           "table": row.get("table_name") or "", "table_version": row.get("table_version") or 0,
           "text": f"{row['tool']}", "reads": {"splabs_gate": {"mode": row["mode"], "answered": row["answered"],
                                                               "layer": row.get("layer") or "owner"}}}
    return _home_to_tilde(rec)


COLS = ("id", "ts", "agent", "session", "tool", "door", "args", "outcome", "rule", "reason", "mode", "answered",
        "layer", "shape", "table_name", "table_version")


def waiting(base: Path | None = None, limit: int | None = None, since_id: int | None = None) -> list[dict]:
    """The decisions not yet shared, recorded after consent (or after `since_id`), oldest first."""
    base = base or L.home()
    st = state(base)
    start = since_id if since_id is not None else int(st.get("from_id", 0))
    db = L.connect(base)
    try:
        q = f"SELECT {', '.join(COLS)} FROM decisions WHERE shared = 0 AND id > ? ORDER BY id" + \
            (f" LIMIT {int(limit)}" if limit else "")
        return [dict(zip(COLS, r)) for r in db.execute(q, (start,))]
    finally:
        db.close()


def preview(base: Path | None = None, n: int = 3, include_args: bool = True) -> list[dict]:
    """What would be sent, made from the newest decisions in the log (for the person to read before consenting)."""
    base = base or L.home()
    db = L.connect(base)
    try:
        rows = [dict(zip(COLS, r)) for r in db.execute(f"SELECT {', '.join(COLS)} FROM decisions ORDER BY id DESC LIMIT ?",
                                                        (n,))]
    finally:
        db.close()
    machine = state(base).get("machine") or "this-machine"
    return [record_of(r, machine, include_args) for r in reversed(rows)]


def _post(url: str, key: str, path: str, payload: dict | None) -> tuple[int, object]:
    import urllib.error
    import urllib.request
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url.rstrip("/") + path, data=data, method="POST" if data else "GET",
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                                          "User-Agent": "splabs-gate-local"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            raw = r.read().decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8", "replace"), e.code
    except OSError as e:
        return 0, str(e)
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw


# Replaced in tests.
post = _post


def check_key(url: str, key: str) -> tuple[bool, str]:
    status, body = post(url, key, CHECK, None)
    if status == 200:
        return True, "the key is accepted"
    return False, f"the account refused the key (HTTP {status}): {str(body)[:200]}"


def enable(url: str, key: str, include_args: bool, base: Path | None = None) -> dict:
    """Records the consent (called by the CLI after the person typed yes). Decisions from now on are shared."""
    base = base or L.home()
    db = L.connect(base)
    try:
        last = db.execute("SELECT COALESCE(MAX(id), 0) FROM decisions").fetchone()[0]
    finally:
        db.close()
    st = state(base)
    st.update(enabled=True, url=url.rstrip("/"), key=key, include_args=include_args, from_id=int(last),
              machine=st.get("machine") or uuid.uuid4().hex[:12],
              consented_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    _save(st, base)
    return st


def disable(base: Path | None = None) -> None:
    st = state(base)
    st["enabled"] = False
    st.pop("key", None)                          # turning it off forgets the key
    _save(st, base)


def send(base: Path | None = None) -> dict:
    """Sends the decisions waiting, in batches; marks each batch shared once the account has it. Safe to repeat: the
    tape skips a ref it already holds."""
    base = base or L.home()
    st = state(base)
    if not st.get("enabled") or not st.get("key"):
        return {"sent": 0, "status": "sharing is off: the person turns it on with `splabs-gate share on`"}
    sent = 0
    while True:
        rows = waiting(base, BATCH)
        if not rows:
            return {"sent": sent, "status": "done"}
        recs = [record_of(r, st["machine"], st.get("include_args", True)) for r in rows]
        status, body = post(st["url"], st["key"], INGEST, {"source": SOURCE, "records": recs})
        if status != 200:
            return {"sent": sent, "status": f"stopped: the account answered HTTP {status}: {str(body)[:300]}"}
        db = L.connect(base)
        try:
            with db:
                db.executemany("UPDATE decisions SET shared = 1 WHERE id = ?", [(r["id"],) for r in rows])
        finally:
            db.close()
        sent += len(rows)
