"""The gate between SocTalk and the systems it acts on. Standard library only; SocTalk's code is not touched.

SocTalk (https://github.com/soctalk/soctalk, Apache-2.0) sends an outside action, `external_action` in a response
playbook, as a signed POST to an address the operator writes in the tenant policy `response_action_endpoints`
(contract read in `src/soctalk/response/capabilities.py`, commit ad7d50f). This module is what answers there:

    from splabs_gate.sender import Sender
    from splabs_gate.soctalk import NotRun, SocTalk, serve

    def do(action, args):                       # your own code: it runs an action the gate passed
        if action == "isolate_host":
            return edr.isolate(args["target"])

    sender = Sender(table="soc_response", read=read)          # `read`: your records, as in splabs_gate.sender
    serve(SocTalk(secret=SECRET, sender=sender, do=do, done="/var/lib/gate/soctalk.db"), port=8787)

What it does with a request:
  1. checks `X-SocTalk-Signature` (HMAC-SHA256 of the exact bytes, with the endpoint's `secret`). SocTalk makes the
     secret optional; here a request without a good signature is refused, 401;
  2. builds the action: the tool is SocTalk's `action`, the arguments are the playbook's own `params`, plus the
     investigation's number in `case_field` (`case_id`; None to leave it out), plus, for the fields named in
     `from_entity` ({"target": "host"}) that the playbook leaves out, the alert's one entity of that type. With none,
     or with two different ones, nothing is chosen: 422;
  3. asks the gate (`Sender.act`), which reads your records, and runs `do` only when the action passes.

Answers: 200 when it ran (`X-Request-Id` is the gate's reference, which SocTalk writes in its audit), 403 with the
gate's reason when it does not pass, 503 when the gate or the reader could not answer. SocTalk counts every answer of
400 and over as a failure and tries again a few times: an action refused is asked again and meets the rules as they
are then, so one a person opened in the meantime passes.

The same request never acts twice. The bytes SocTalk signs carry the run's number and are the same on every try, so
their digest names the action in `done` (an SQLite file; keep it, a new one forgets). One that ran answers 200 again
without running. One that began and whose end is not known (`do` raised, the process died) answers 409 until a person
looks at the system and calls `forget(digest)`: `do` raises `NotRun` when it is certain that nothing happened, and then
the next try is asked again. `X-SocTalk-Delivery` is not used for this: the signature does not cover it.

SocTalk posts only to an https address reachable from the internet (it refuses private ones), so put this behind your
own TLS entrance. Today a person approves in SocTalk before the request leaves; the gate decides after that person.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional

from .client import loads_once
from .sender import Sender

SIGNATURE = "X-SocTalk-Signature"
MAX_BODY = 1_000_000
NOT_ANSWERED = ("reader", "unreachable", "request", "busy", "rounds")      # Sender's own reasons: the rules did not answer


class NotRun(RuntimeError):
    """Raised by `do` when the action certainly did not happen: the next try may ask again."""


class SocTalk:
    def __init__(self, secret: str, sender: Sender, do: Callable[[str, dict], Any], done: str,
                 case_field: Optional[str] = "case_id", from_entity: Optional[dict] = None, agent: str = "soctalk"):
        if not secret:
            raise ValueError("give the endpoint's secret, the one written in SocTalk's response_action_endpoints")
        if not done or done == ":memory:":
            raise ValueError("give a file for the actions already run (done=...): without it a repeated request acts twice")
        self.secret, self.sender, self.do, self.done = secret.encode(), sender, do, done
        self.case_field, self.from_entity, self.agent = case_field, dict(from_entity or {}), agent
        with closing(self._db()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS soctalk_done (digest TEXT PRIMARY KEY, state TEXT NOT NULL, ref TEXT NOT NULL DEFAULT '')")

    def _db(self):
        return sqlite3.connect(self.done, timeout=30)

    # ---- the actions already run ----
    def _begin(self, digest: str):
        """None when this request may act now, else (state, ref) of the one that came before."""
        with closing(self._db()) as db, db:
            if db.execute("INSERT OR IGNORE INTO soctalk_done (digest, state) VALUES (?, 'begun')", (digest,)).rowcount:
                return None
            return db.execute("SELECT state, ref FROM soctalk_done WHERE digest = ?", (digest,)).fetchone() or ("begun", "")

    def _ran(self, digest: str, ref: str) -> None:
        with closing(self._db()) as db, db:
            db.execute("UPDATE soctalk_done SET state = 'ran', ref = ? WHERE digest = ?", (ref, digest))

    def forget(self, digest: str) -> None:
        """A person has looked at the system: the action may be asked again."""
        with closing(self._db()) as db, db:
            db.execute("DELETE FROM soctalk_done WHERE digest = ?", (digest,))

    # ---- a request ----
    def action(self, body: dict) -> tuple[str, dict]:
        """The tool and its arguments from SocTalk's body. ValueError says why there is none."""
        tool, params, envelope = body.get("action"), body.get("params"), body.get("envelope")
        if not isinstance(tool, str) or not tool:
            raise ValueError("the request names no action")
        if not isinstance(params, dict) or not isinstance(envelope, dict):
            raise ValueError("params and envelope must be objects")
        args = dict(params)
        for name, kind in self.from_entity.items():
            if name in args:
                continue
            found = {e["value"] for e in envelope.get("entities") or []
                     if isinstance(e, dict) and e.get("type") == kind and isinstance(e.get("value"), str) and e["value"]}
            if len(found) != 1:
                raise ValueError(f"{name}: the alert names {len(found)} different entities of type {kind}, not one")
            args[name] = found.pop()
        if self.case_field:
            case = envelope.get("investigation_id")
            if not isinstance(case, str) or not case:
                raise ValueError("the envelope has no investigation_id")
            if args.get(self.case_field, case) != case:
                raise ValueError(f"{self.case_field} of the playbook is not the investigation of the request")
            args[self.case_field] = case
        return tool, args

    def handle(self, raw: bytes, signature: str) -> tuple[int, dict]:
        """The status and the JSON answer for one request."""
        good = "sha256=" + hmac.new(self.secret, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good.encode(), (signature or "").encode("utf-8", "replace")):
            return 401, {"ran": False, "reason": "the signature is not good"}
        try:
            body = loads_once(raw)
            if not isinstance(body, dict):
                raise ValueError("the body is not a JSON object")
            tool, args = self.action(body)
        except ValueError as e:
            return 422, {"ran": False, "reason": str(e)}
        digest, session = hashlib.sha256(raw).hexdigest(), str(body["envelope"].get("run_id") or "")
        before = self._begin(digest)
        if before:
            if before[0] == "ran":
                return 200, {"ran": True, "ref": before[1], "repeated": True}
            return 409, {"ran": False, "digest": digest, "reason": "this action began and its end is not known: a person checks"}
        began = False

        def run():
            nonlocal began
            began = True
            return self.do(tool, args)
        try:
            out = self.sender.act(tool, args, do=run, session=f"soctalk:{session}" if session else None, agent=self.agent)
        except NotRun as e:
            self.forget(digest)
            return 502, {"ran": False, "reason": f"the action did not run: {e}"}
        except Exception as e:  # noqa: BLE001
            if not began:                              # it broke before the action: nothing happened
                self.forget(digest)
                return 503, {"ran": False, "reason": f"the action was not checked ({type(e).__name__})"}
            return 502, {"ran": False, "digest": digest, "reason": f"the action began and failed ({type(e).__name__}): its end is not known"}
        if not out.passes:
            self.forget(digest)
            return (503 if out.rule in NOT_ANSWERED else 403), {"ran": False, "ref": out.ref, "rule": out.rule, "reason": out.reason}
        self._ran(digest, out.ref)
        return 200, {"ran": True, "ref": out.ref}


def make_handler(soctalk: SocTalk):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30

        def log_message(self, *a):
            pass

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length") or "")
            except ValueError:
                size = -1
            if not 0 <= size <= MAX_BODY:
                self.close_connection = True
                status, out = 413, {"ran": False, "reason": f"a body of at most {MAX_BODY} bytes, with its length"}
            else:
                status, out = soctalk.handle(self.rfile.read(size), self.headers.get(SIGNATURE, ""))
            data = json.dumps(out).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if out.get("ref"):
                self.send_header("X-Request-Id", out["ref"])
            self.end_headers()
            self.wfile.write(data)
    return Handler


def serve(soctalk: SocTalk, host: str = "127.0.0.1", port: int = 8787) -> None:
    ThreadingHTTPServer((host, port), make_handler(soctalk)).serve_forever()
