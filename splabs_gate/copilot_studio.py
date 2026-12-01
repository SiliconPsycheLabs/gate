"""The gate in front of Microsoft Copilot Studio agents (external threat detection interface).

Copilot Studio calls an HTTPS endpoint before each tool a generative-orchestration agent is about to run. This module
is that endpoint: a standalone server (standard library, plus PyJWT for the Entra token) that answers `blockAction`
true or false from the gate's table engine, through the action manager (`Gate.decide`). Contract:
https://learn.microsoft.com/en-us/microsoft-copilot-studio/external-security-webhooks-interface-developers

    pip install "PyJWT[crypto]"          # the only dependency outside the standard library (token validation)
    python -m splabs_gate.copilot_studio --config copilot.json [--host 0.0.0.0] [--port 8780] [--base-path /api/agentSecurity]

  POST {base}/validate?api-version=...              {"isSuccessful": true, "status": "OK"} when the gate answers
  POST {base}/analyze-tool-execution?api-version=...  {"blockAction": bool, "reasonCode"?, "reason"?, "diagnostics"?}

What goes to the gate, and what does not (entrance wall, step 2): the tool (`toolDefinition.name`, or the `tool` of a
`tools` row), its arguments (`inputValues`), the session (`conversationMetadata.conversationId`) and the agent
(`conversationMetadata.agent.id`). `plannerContext` (the user's message, the planner's thought, the chat history) is
never read for a decision and never sent: the same action in the same conversation gets the same answer. The only part
of `plannerContext` the adapter reads is `previousToolOutputs`, to learn that a tool it let through ran (`Gate.ran`).

Answers: a call the table lets through is `blockAction: false`. One it does not is `blockAction: true`, `reasonCode`
1001 and the table's fixed reason. One that a person must open (a closed door) is `reasonCode` 1002; the person opens
that exact action in the console, and the same call, asked again, passes once. Anything the adapter cannot decide (the
gate does not answer inside `deadline_ms`, the account is not configured, the body cannot be read as an action) is
`blockAction: true` too (1003, 1004, 1005): fail closed. Copilot Studio itself treats a late answer as "allow", and what
it does with an error status (HTTP 4xx/5xx) is the admin's "if the provider does not answer" setting on its side.

Entra token, checked on every call: RS256 signature against the tenant's published keys, `iss` is the tenant named in
`tid`, `aud` one of the configured `audiences`, and the caller's app id (`appid` or `azp`) one of the apps the tenant
lists. A token that is expired, unsigned (`alg: none`), signed by another key or for another tenant/app/audience gets
HTTP 401 and no decision.

Config (JSON; a value "env:NAME" is read from the environment, so a key never sits in the file):

    {"gate_url": "https://splabs.io",
     "audiences": ["https://gate.example.com", "api://<app-id>"],
     "tenants": {"<tenant-guid>": {"apps": {"<registered-app-id>": {
         "token": "env:GATE_TOKEN_ACME", "table": "acme_copilot",
         "tools": {"Send email": {"tool": "send_mail", "lists": ["to", "cc", "bcc"],
                                   "defaults": {"from": "agent@acme.example", "cc": [], "subject": "", "body": "", "attachments": []}}},
         "agents": {"<agent-guid>": {"table": "acme_sales_agent"}}}}}}}

`tools` rows are looked up by the tool's `id` first, then its `name`; with no row the gate's tool is the name and the
arguments are `inputValues` unchanged. `lists` splits a text field of addresses on `;` and `,` into a list (the mail
reader reads lists); `defaults` fills a field the call did not carry (Copilot sends only the inputs it filled). `agents`,
when present, limits the app to those agents (any other agent is blocked) and lets one override `table`, `token`,
`tools`. Standard library only, apart from PyJWT.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional

from .client import Decision, DuplicateKey, Gate, _urllib_transport, loads_once

API_VERSION_DEFAULT = "2025-05-01"
DEADLINE_MS = 800            # Copilot Studio gives 1,000 ms; the rest is the network and the adapter's own work
MAX_BODY = 2_000_000
PENDING_TTL = 3600           # seconds a passed action waits for the tool's output to be listed
PENDING_MAX = 50             # per conversation, like the manager's own cap

REASON_RULE, REASON_PERSON, REASON_UNREACHABLE, REASON_CONFIG, REASON_UNREADABLE = 1001, 1002, 1003, 1004, 1005


class AuthError(Exception):
    pass


class BadRequest(Exception):
    pass


def _secret(v: Any) -> str:
    if isinstance(v, str) and v.startswith("env:"):
        return os.environ.get(v[4:], "")
    return v if isinstance(v, str) else ""


def _error(code: int, message: str, status: int, **diag) -> tuple[int, dict]:
    out = {"errorCode": code, "message": message, "httpStatus": status}
    if diag:
        out["diagnostics"] = json.dumps(diag, sort_keys=True)
    return status, out


def _block(code: int, reason: str, **diag) -> dict:
    out = {"blockAction": True, "reasonCode": code, "reason": reason}
    if diag:
        out["diagnostics"] = json.dumps(diag, sort_keys=True)
    return out


# ---- Entra token ---------------------------------------------------------------------------------------------------
class Jwks:
    """Microsoft's published signing keys, by tenant, cached. `fetch(tenant) -> {"keys": [...]}` is replaceable (tests)."""

    def __init__(self, fetch: Optional[Callable[[str], dict]] = None, ttl: float = 3600.0, retry: float = 60.0):
        self.fetch, self.ttl, self.retry = fetch or self._http, ttl, retry
        self._keys: dict[str, dict[str, Any]] = {}
        self._at: dict[str, float] = {}
        self._tried: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _http(tenant: str) -> dict:
        url = f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys"
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "splabs-gate-sdk"}), timeout=3) as r:
            return json.loads(r.read().decode())

    def refresh(self, tenant: str) -> None:
        import jwt
        doc = self.fetch(tenant)
        keys = {}
        for k in doc.get("keys", []):
            if k.get("kty") == "RSA" and k.get("kid"):
                keys[k["kid"]] = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(k))
        with self._lock:
            self._keys[tenant], self._at[tenant] = keys, time.monotonic()

    def key(self, tenant: str, kid: str):
        now = time.monotonic()
        if tenant not in self._keys or now - self._at.get(tenant, 0) > self.ttl:
            self._try(tenant, now)
        elif kid not in self._keys[tenant]:                  # a key rotated in: look again, but not on every bad token
            self._try(tenant, now)
        return self._keys.get(tenant, {}).get(kid)

    def _try(self, tenant: str, now: float) -> None:
        if now - self._tried.get(tenant, -1e9) < self.retry and tenant in self._keys:
            return
        self._tried[tenant] = now
        try:
            self.refresh(tenant)
        except Exception:  # noqa: BLE001  the keys cannot be read: the token is not accepted
            pass


def validate_token(token: str, tenants: dict, audiences: list[str], jwks: Jwks, leeway: int = 60) -> dict:
    """The token's verified claims plus the tenant and app it belongs to. Raises AuthError with a reason."""
    try:
        import jwt
    except ImportError:
        raise AuthError("the token cannot be checked: PyJWT is not installed") from None
    try:
        header = jwt.get_unverified_header(token)
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        raise AuthError("the bearer token is not a JWT") from None
    if header.get("alg") != "RS256":
        raise AuthError("the token is not signed with RS256")
    tid = unverified.get("tid")
    if not isinstance(tid, str) or tid not in tenants:
        raise AuthError("the token's tenant is not one of ours")
    key = jwks.key(tid, str(header.get("kid", "")))
    if key is None:
        raise AuthError("the token's signing key is not one of the tenant's published keys")
    try:
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=audiences,
                            issuer=[f"https://sts.windows.net/{tid}/", f"https://login.microsoftonline.com/{tid}/v2.0"],
                            options={"require": ["exp", "iss", "aud"]}, leeway=leeway)
    except jwt.ExpiredSignatureError:
        raise AuthError("the token has expired") from None
    except jwt.InvalidAudienceError:
        raise AuthError("the token is for another audience") from None
    except jwt.InvalidIssuerError:
        raise AuthError("the token was issued by another tenant") from None
    except jwt.PyJWTError:
        raise AuthError("the token is not valid") from None
    app = claims.get("appid") or claims.get("azp")
    if claims.get("tid") != tid or not isinstance(app, str) or app not in (tenants[tid].get("apps") or {}):
        raise AuthError("the calling app is not registered for this adapter")
    return {"tenant": tid, "app": app, "claims": claims}


# ---- what a passed action waits for ----------------------------------------------------------------------------------
class Confirmations:
    """Copilot Studio sends no callback when a tool ran. A later call lists the outputs of the tools that did
    (`previousToolOutputs`): each unseen output of a tool the adapter let through confirms the oldest such action."""

    def __init__(self):
        self._lock = threading.Lock()
        self._waiting: dict[str, list[dict]] = {}
        self._seen: dict[str, set] = {}

    def passed(self, conv: str, ref: str, tool_id: str, tool_name: str) -> None:
        if not ref:
            return
        now = time.time()
        with self._lock:
            rows = [r for r in self._waiting.get(conv, []) if now - r["at"] < PENDING_TTL]
            rows.append({"ref": ref, "id": tool_id, "name": tool_name, "at": now})
            self._waiting[conv] = rows[-PENDING_MAX:]

    def ran(self, conv: str, outputs: Any) -> list[str]:
        """The refs of the passed actions these outputs show ran, oldest first; each output counts once."""
        if not isinstance(outputs, list):
            return []
        found = []
        with self._lock:
            seen = self._seen.setdefault(conv, set())
            for o in outputs:
                if not isinstance(o, dict):
                    continue
                ident = json.dumps([o.get("toolId"), o.get("timestamp")] if o.get("timestamp") else o, sort_keys=True, default=str)
                if ident in seen:
                    continue
                for i, r in enumerate(self._waiting.get(conv, [])):
                    if (r["id"] and o.get("toolId") == r["id"]) or (not r["id"] and o.get("toolName") == r["name"]):
                        seen.add(ident)
                        found.append(self._waiting[conv].pop(i)["ref"])
                        break
            if len(seen) > 500:
                seen.clear()
        return found


# ---- the adapter -----------------------------------------------------------------------------------------------------
def _split(v: Any) -> Any:
    if v is None or v == "":
        return []
    if isinstance(v, str):
        return [p.strip() for p in re.split(r"[;,]", v) if p.strip()]
    return v


def translate(row: Optional[dict], tool_def: dict, values: dict) -> tuple[str, dict]:
    """The gate's tool and arguments for one Copilot tool call. No text of the conversation is involved."""
    row = row or {}
    args = dict(values)
    for f in row.get("lists") or []:
        if f in args:
            args[f] = _split(args[f])
    for k, v in (row.get("defaults") or {}).items():
        args.setdefault(k, v)
    for f in row.get("lists") or []:
        if f in args and isinstance(args[f], str):
            args[f] = _split(args[f])
    return str(row.get("tool") or tool_def["name"]), args


class Adapter:
    def __init__(self, config: dict, jwks: Optional[Jwks] = None, gate_factory: Optional[Callable[..., Gate]] = None,
                 health: Optional[Callable[[], bool]] = None, deadline_ms: int = DEADLINE_MS):
        self.cfg = config
        self.tenants = config.get("tenants") or {}
        self.audiences = list(config.get("audiences") or [])
        if not self.tenants or not self.audiences:
            raise ValueError("the config names no tenant or no audience")
        try:
            import jwt  # noqa: F401
        except ImportError:
            raise RuntimeError('token validation needs PyJWT: pip install "PyJWT[crypto]"') from None
        self.jwks = jwks or Jwks()
        self.deadline = deadline_ms / 1000.0
        self.url = config.get("gate_url") or "https://splabs.io"
        self._gate_factory = gate_factory
        self._transports: dict[str, Callable] = {}
        self._health = health or self._ping
        self.confirmations = Confirmations()
        self.pool = ThreadPoolExecutor(max_workers=32, thread_name_prefix="copilot-gate")
        self.background = ThreadPoolExecutor(max_workers=4, thread_name_prefix="copilot-ran")

    # -- gate access
    def _gate(self, token: str, table: str, session: str, agent: str) -> Gate:
        if self._gate_factory:
            return self._gate_factory(token=token, table=table, session=session, agent=agent)
        if token not in self._transports:             # one TLS context per account key, not one per call
            self._transports[token] = _urllib_transport(self.url, token, self.deadline)
        return Gate(table=table, session=session, agent=agent, transport=self._transports[token])

    def _ping(self) -> bool:
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url.rstrip("/") + "/ping", headers={"User-Agent": "splabs-gate-sdk"}), timeout=2) as r:
                return r.status == 200
        except (urllib.error.URLError, OSError):
            return False

    def prefetch(self) -> None:
        for tid in self.tenants:
            try:
                self.jwks.refresh(tid)
            except Exception:  # noqa: BLE001
                pass

    # -- the two endpoints
    def authenticate(self, authorization: str) -> dict:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthError("no bearer token")
        return validate_token(token.strip(), self.tenants, self.audiences, self.jwks)

    def validate(self, authorization: str) -> tuple[int, dict]:
        try:
            self.authenticate(authorization)
        except AuthError as e:
            return _error(2003, f"Authentication failed: {e}", 401)
        if not self._health():
            return _error(5031, "Validation failed. The gate is not reachable.", 503)
        return 200, {"isSuccessful": True, "status": "OK"}

    def _account(self, auth: dict, agent_id: str) -> Optional[dict]:
        app = dict(self.tenants[auth["tenant"]]["apps"][auth["app"]])
        agents = app.pop("agents", None)
        if agents is not None:
            if agent_id not in agents:
                return None
            app.update(agents[agent_id] or {})
        return app

    @staticmethod
    def _parse(body: Any) -> tuple[dict, dict, str, str, str]:
        if not isinstance(body, dict):
            raise BadRequest("the body is not a JSON object", "body")
        tool = body.get("toolDefinition")
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
            raise BadRequest("Missing required field: toolDefinition", "toolDefinition")
        values = body.get("inputValues")
        if not isinstance(values, dict):
            raise BadRequest("Missing required field: inputValues", "inputValues")
        meta = body.get("conversationMetadata")
        agent = (meta or {}).get("agent") if isinstance(meta, dict) else None
        if not isinstance(meta, dict) or not isinstance(agent, dict) or not isinstance(agent.get("id"), str):
            raise BadRequest("Missing required field: conversationMetadata.agent.id", "conversationMetadata")
        conv = meta.get("conversationId")
        if not isinstance(conv, str) or not conv:
            raise BadRequest("Missing required field: conversationMetadata.conversationId", "conversationMetadata.conversationId")
        return tool, values, conv, agent["id"], str(agent.get("tenantId") or "")

    def analyze(self, authorization: str, body: Any) -> tuple[int, dict]:
        started = time.monotonic()
        try:
            auth = self.authenticate(authorization)
        except AuthError as e:
            return _error(2003, f"Authentication failed: {e}", 401)
        try:
            tool, values, conv, agent_id, agent_tenant = self._parse(body)
        except BadRequest as e:
            return _error(4001, str(e.args[0]), 400, missingField=e.args[1])
        if agent_tenant and agent_tenant != auth["tenant"]:
            return 200, _block(REASON_CONFIG, "This agent belongs to another tenant than the caller's.")
        account = self._account(auth, agent_id)
        token, table = _secret((account or {}).get("token")), str((account or {}).get("table") or "")
        if account is None or not token or not table:
            return 200, _block(REASON_CONFIG, "The gate is not set up for this agent: the action does not pass.")
        row = (account.get("tools") or {})
        row = row.get(tool.get("id")) or row.get(tool["name"])
        gate_tool, args = translate(row, tool, values)
        session = f"copilot:{conv}"
        planner = body.get("plannerContext")
        outputs = None
        if isinstance(planner, dict):
            outputs = planner.get("previousToolOutputs", planner.get("previousToolsOutputs"))
        gate = self._gate(token, table, session, agent_id)
        for ref in self.confirmations.ran(session, outputs):           # off the clock: the answer does not wait for them
            self.background.submit(self._confirm, gate, ref)
        remaining = max(0.05, self.deadline - (time.monotonic() - started))
        fut = self.pool.submit(gate.decide, gate_tool, args)
        try:
            d: Decision = fut.result(timeout=remaining)
        except FutureTimeout:
            fut.add_done_callback(lambda f: self._give_back(gate, f))     # if it passes after we said block, it did not run
            return 200, _block(REASON_UNREACHABLE, "The gate did not answer in time: the action does not pass.")
        except Exception:  # noqa: BLE001
            return 200, _block(REASON_UNREACHABLE, "The gate could not be asked: the action does not pass.")
        if d.passes:
            self.confirmations.passed(session, d.ref, str(tool.get("id") or ""), tool["name"])
            return 200, {"blockAction": False}
        if d.rule == "unreachable":
            return 200, _block(REASON_UNREACHABLE, d.reason)
        if d.rule == "request":
            return 200, _block(REASON_CONFIG, d.reason)
        if d.rule.endswith(":closed"):
            return 200, _block(REASON_PERSON, f"A person must open this action: {d.reason}", rule=d.rule)
        return 200, _block(REASON_RULE, d.reason, rule=d.rule)

    @staticmethod
    def _confirm(gate: Gate, ref: str) -> None:
        try:
            gate.ran(Decision(True, ref=ref))
        except Exception:  # noqa: BLE001  best effort, like the client's own
            pass

    @staticmethod
    def _give_back(gate: Gate, fut) -> None:
        try:
            gate.release(fut.result())
        except Exception:  # noqa: BLE001
            pass


# ---- the server ------------------------------------------------------------------------------------------------------
def make_handler(adapter: Adapter, base_path: str = ""):
    base = "/" + base_path.strip("/") if base_path.strip("/") else ""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status: int, body: dict):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if self.headers.get("x-ms-correlation-id"):
                self.send_header("x-ms-correlation-id", self.headers["x-ms-correlation-id"][:100])
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            path = self.path.split("?", 1)[0].rstrip("/")
            size = int(self.headers.get("Content-Length") or 0)
            if size > MAX_BODY:
                return self._send(*_error(4131, "The body is too large.", 413))
            raw = self.rfile.read(size) if size else b""
            auth = self.headers.get("Authorization", "")
            if path == base + "/validate":
                return self._send(*adapter.validate(auth))
            if path == base + "/analyze-tool-execution":
                try:
                    body = loads_once(raw or b"null")
                except ValueError as bad:
                    try:
                        adapter.authenticate(auth)
                    except AuthError as e:
                        return self._send(*_error(2003, f"Authentication failed: {e}", 401))
                    if isinstance(bad, DuplicateKey):   # Copilot Studio reads one of the two values, the gate cannot know
                        return self._send(200, _block(REASON_UNREADABLE, "The action writes a key twice: it is not "
                                                      "decided, so it does not run.", detail=str(bad)))
                    return self._send(*_error(4000, "The body is not valid JSON.", 400))
                return self._send(*adapter.analyze(auth, body))
            self._send(*_error(4040, "No such endpoint.", 404))

        def _not_allowed(self):
            self._send(*_error(4050, "Use POST.", 405))
        do_GET = do_PUT = do_DELETE = do_PATCH = _not_allowed

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="splabs_gate.copilot_studio")
    ap.add_argument("--config", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8780)
    ap.add_argument("--base-path", default="")
    ap.add_argument("--deadline-ms", type=int, default=DEADLINE_MS)
    a = ap.parse_args(argv)
    with open(a.config) as f:
        adapter = Adapter(json.load(f), deadline_ms=a.deadline_ms)
    threading.Thread(target=adapter.prefetch, daemon=True).start()
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(adapter, a.base_path))
    print(f"copilot studio adapter on http://{a.host}:{a.port}{a.base_path}", file=sys.stderr, flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
