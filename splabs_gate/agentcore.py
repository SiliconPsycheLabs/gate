"""The gate in front of the tools of an Amazon Bedrock AgentCore Gateway (interceptor Lambda).

An AgentCore Gateway can call a Lambda function before it calls a target (a REQUEST interceptor) and before it answers
the caller (a RESPONSE interceptor). This module is that function, one handler for both. Contract:
https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html

    handler          the Lambda entry point: `splabs_gate.agentcore.handler` (REQUEST or RESPONSE, told apart by the event)
    request_handler  the same for a function that is only attached as the REQUEST interceptor
    response_handler the same for a function that is only attached as the RESPONSE interceptor

Both interceptors are configured with `passRequestHeaders: true` (the session is read from `Mcp-Session-Id`).

REQUEST. Only a JSON-RPC `tools/call` is decided; every other MCP method (initialize, tools/list, ping, ...) goes on
unchanged. For a `tools/call` the gate gets the tool and its `arguments` (`POST /manager/decide`):
  - passes: the request goes on to the target, with one addition, a reference to the gate's answer in
    `params._meta["splabs.gate/ref"]` (any value a caller put there is replaced), so the RESPONSE interceptor can tell
    the gate that the action ran. The target's arguments are not touched. The reference is also kept for five minutes
    in the function instance, for a gateway that shows the RESPONSE interceptor the request as the caller sent it.
  - does not pass: the interceptor answers at once with `transformedGatewayResponse`, a JSON-RPC tool result with
    `isError: true` and the table's fixed reason as its text. The target never runs; the model reads the reason.
  - the gate does not answer inside `GATE_DEADLINE_MS`, the account is not configured, or the call cannot be read as an
    action: the same refusal (fail closed), with the reason saying so. An error inside the handler on a `tools/call`
    is a refusal too.

RESPONSE. When the response is the answer to a `tools/call` the REQUEST interceptor passed (it carries the reference),
the gate is told: `ran` when the target answered, `release` when the answer is a JSON-RPC error or `isError: true`. The
response itself is returned unchanged. A refusal made by the REQUEST interceptor has no reference, so nothing is sent.
Tool output is never sent to the gate.

What the gate is given: the tool name, the `arguments`, the session and the agent name. The user's message, the model's
text and the headers (the bearer token included) are never read for a decision and never sent.

Tool names. A gateway names a tool `<target>___<tool>` (three underscores). The gate's tool is the part after the
separator, so a door of the table is named after the tool itself (`send_mail`), whichever target serves it. Two targets
with a tool of the same name share that door. `GATE_TOOL_NAMES` (JSON) maps a full gateway name to the name the table
uses and wins over the rule; `GATE_KEEP_TARGET_PREFIX=1` sends the full gateway name instead.

Session. `Mcp-Session-Id` when the gateway sends one; else the `client_id` or `sub` claim of the bearer token (the
gateway has already validated the token; it is read only to name the session); else one session for the gateway. The
name is `GATE_SESSION_PREFIX` (default `agentcore:`) followed by that value.

Settings (Lambda environment variables):
  GATE_TABLE             the rules table (required)
  GATE_TOKEN             the account's key; or GATE_TOKEN_SECRET_ID, an AWS Secrets Manager secret id or ARN whose
                         value is the key (a plain string, or JSON with a `token` field). The key is never in code.
  GATE_URL               https://splabs.io (default)
  GATE_AGENT             the agent's name on the tape (default `agentcore`)
  GATE_DEADLINE_MS       the longest a decision may take before the call is refused (default 5000)
  GATE_SESSION_PREFIX, GATE_TOOL_NAMES, GATE_KEEP_TARGET_PREFIX   as above
Standard library only (boto3, present in the Lambda runtime, is used only to read the secret).
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any, Optional

from .client import Decision, Gate

OUTPUT_VERSION = "1.0"
REF_KEY = "splabs.gate/ref"
TARGET_SEPARATOR = "___"
DEADLINE_MS = 5000

_pool = ThreadPoolExecutor(max_workers=8)
_secret_cache: dict[str, str] = {}
_secret_lock = threading.Lock()
_passed: dict[tuple[str, str], tuple[float, str]] = {}    # (session, JSON-RPC id) -> (time, ref): see _remember
_passed_lock = threading.Lock()
PASSED_TTL, PASSED_MAX = 300.0, 1000


# ---- settings -------------------------------------------------------------------------------------------------------
def _read_secret(secret_id: str) -> str:
    with _secret_lock:
        if secret_id in _secret_cache:
            return _secret_cache[secret_id]
    import boto3  # in the Lambda runtime; imported here so the module loads without it
    value = boto3.client("secretsmanager").get_secret_value(SecretId=secret_id).get("SecretString", "")
    try:
        doc = json.loads(value)
        if isinstance(doc, dict):
            value = str(doc.get("token") or doc.get("GATE_TOKEN") or "")
    except ValueError:
        pass
    with _secret_lock:
        _secret_cache[secret_id] = value.strip()
    return _secret_cache[secret_id]


def _token() -> str:
    direct = os.environ.get("GATE_TOKEN", "")
    if direct:
        return direct
    sid = os.environ.get("GATE_TOKEN_SECRET_ID", "")
    return _read_secret(sid) if sid else ""


def _deadline() -> float:
    try:
        return max(0.2, int(os.environ.get("GATE_DEADLINE_MS", DEADLINE_MS)) / 1000.0)
    except ValueError:
        return DEADLINE_MS / 1000.0


# ---- the event ------------------------------------------------------------------------------------------------------
def _header(headers: Any, name: str) -> str:
    if isinstance(headers, dict):
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == name.lower() and isinstance(v, str):
                return v
    return ""


def _claim(authorization: str) -> str:
    """client_id or sub of a bearer JWT, read without checking: the gateway already did, and this only names a session."""
    parts = authorization.split(" ", 1)[-1].split(".")
    if len(parts) != 3:
        return ""
    try:
        doc = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError):
        return ""
    for k in ("client_id", "sub"):
        if isinstance(doc, dict) and isinstance(doc.get(k), str) and doc[k]:
            return doc[k]
    return ""


def session_of(headers: Any) -> str:
    prefix = os.environ.get("GATE_SESSION_PREFIX", "agentcore:")
    ident = _header(headers, "Mcp-Session-Id") or _claim(_header(headers, "Authorization")) or "gateway"
    return (prefix + ident)[:200]


def tool_of(name: str) -> str:
    """The name the table knows: see 'Tool names' in the module text."""
    try:
        mapped = json.loads(os.environ.get("GATE_TOOL_NAMES") or "{}")
    except ValueError:
        mapped = {}
    if isinstance(mapped, dict) and isinstance(mapped.get(name), str) and mapped[name]:
        return mapped[name]
    if os.environ.get("GATE_KEEP_TARGET_PREFIX") == "1" or TARGET_SEPARATOR not in name:
        return name
    return name.split(TARGET_SEPARATOR, 1)[1] or name


def _is_call(msg: Any) -> bool:
    return isinstance(msg, dict) and msg.get("method") == "tools/call"


def _refusal_body(msg_id: Any, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": text}], "isError": True}}


def _short_circuit(body: dict) -> dict:
    return {"interceptorOutputVersion": OUTPUT_VERSION,
            "mcp": {"transformedGatewayResponse": {"statusCode": 200, "body": body}}}


def _forward(body: Any) -> dict:
    return {"interceptorOutputVersion": OUTPUT_VERSION, "mcp": {"transformedGatewayRequest": {"body": body}}}


def _remember(session: str, msg_id: Any, ref: str) -> None:
    """Besides the reference carried in the request, the reference is kept in this function instance for a few minutes:
    if the gateway shows the RESPONSE interceptor the request as the caller sent it (without the reference), a warm
    instance that served the REQUEST can still find it. A different instance cannot, and then nothing is confirmed."""
    now = time.monotonic()
    with _passed_lock:
        for k in [k for k, (t, _) in _passed.items() if now - t > PASSED_TTL]:
            _passed.pop(k, None)
        if len(_passed) >= PASSED_MAX:
            _passed.pop(min(_passed, key=lambda k: _passed[k][0]), None)
        _passed[(session, json.dumps(msg_id, sort_keys=True))] = (now, ref)


def _recall(session: str, msg_id: Any) -> str:
    with _passed_lock:
        return _passed.pop((session, json.dumps(msg_id, sort_keys=True)), (0.0, ""))[1]


# ---- REQUEST --------------------------------------------------------------------------------------------------------
def _decide(gate: Gate, tool: str, args: dict, deadline: float) -> Decision:
    """The decision, or a refusal when it does not come in time. A decision that passes after the call was refused is
    given back to the gate (best effort: a function that has returned may not be given the time to do it)."""
    fut = _pool.submit(gate.decide, tool, args)
    try:
        return fut.result(timeout=deadline)
    except FutureTimeout:
        fut.add_done_callback(lambda f: (not f.cancelled() and f.exception() is None and gate.release(f.result())))
        return Decision(False, f"the gate did not answer within {int(deadline * 1000)} ms, so the action was not checked", "deadline")
    except Exception as e:  # noqa: BLE001  anything the client could not turn into an answer
        return Decision(False, f"the gate could not be asked ({type(e).__name__}), so the action was not checked", "unreachable")


def _gate_for(session: str, deadline: float) -> Optional[Gate]:
    table, token = os.environ.get("GATE_TABLE", ""), _token()
    if not table or not token:
        return None
    return Gate(table=table, session=session, agent=os.environ.get("GATE_AGENT", "agentcore"),
                url=os.environ.get("GATE_URL", "https://splabs.io"), token=token, timeout=deadline)


def _check_call(msg: dict, headers: Any) -> tuple[Optional[Decision], str]:
    """(decision, text of the refusal if any). A call that cannot be read as an action does not pass."""
    params = msg.get("params")
    name = params.get("name") if isinstance(params, dict) else None
    args = params.get("arguments") if isinstance(params, dict) else None
    if not isinstance(name, str) or not name or not (args is None or isinstance(args, dict)):
        d = Decision(False, "the call could not be read as an action (no tool name, or arguments that are not an object)", "unreadable")
        return d, d.message()
    deadline = _deadline()
    gate = _gate_for(session_of(headers), deadline)
    if gate is None:
        d = Decision(False, "the gate is not configured for this gateway (GATE_TABLE and the account key), so the action was not checked", "config")
        return d, d.message()
    d = _decide(gate, tool_of(name), args or {}, deadline)
    return d, ("" if d.passes else d.message())


def request_handler(event: dict, context: Any = None) -> dict:
    msg: Any = None
    try:
        mcp = event.get("mcp") or {}
        req = mcp.get("gatewayRequest") or {}
        msg = req.get("body")
        if isinstance(msg, list):                                     # a JSON-RPC batch: no part of it is decided one by one
            if any(_is_call(m) for m in msg):
                return _short_circuit({"jsonrpc": "2.0", "id": None, "error": {
                    "code": -32600, "message": "DENIED by the gate: a batch that holds a tool call is not checked, send each call alone"}})
            return _forward(msg)
        if not _is_call(msg):
            return _forward(msg)                                      # initialize, tools/list, ping, notifications ...
        d, refusal = _check_call(msg, req.get("headers"))
        if not d.passes:
            return _short_circuit(_refusal_body(msg.get("id"), refusal))
        _remember(session_of(req.get("headers")), msg.get("id"), d.ref)
        params = dict(msg.get("params") or {})
        meta = {k: v for k, v in (params.get("_meta") or {}).items() if k != REF_KEY} if isinstance(params.get("_meta"), dict) else {}
        meta[REF_KEY] = d.ref
        params["_meta"] = meta
        return _forward({**msg, "params": params})
    except Exception as e:  # noqa: BLE001  fail closed on a call; anything else goes on untouched
        if _is_call(msg) or msg is None:
            d = Decision(False, f"the interceptor failed ({type(e).__name__}), so the action was not checked", "interceptor")
            return _short_circuit(_refusal_body(msg.get("id") if isinstance(msg, dict) else None, d.message()))
        return _forward(msg)


# ---- RESPONSE -------------------------------------------------------------------------------------------------------
def _confirm(headers: Any, req_body: dict, resp_body: Any) -> None:
    params = req_body.get("params") if isinstance(req_body.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    if not isinstance(resp_body, dict) or resp_body.get("id") != req_body.get("id") or not ("result" in resp_body or "error" in resp_body):
        return                                                         # a progress event or a request of the server's own
    ref = meta.get(REF_KEY)
    if not isinstance(ref, str) or not ref:
        ref = _recall(session_of(headers), req_body.get("id"))
    if not ref:
        return                                                         # refused by the REQUEST interceptor, or never decided
    gate = _gate_for(session_of(headers), _deadline())
    if gate is None:
        return
    d = Decision(True, ref=ref)
    failed = "error" in resp_body or bool((resp_body.get("result") or {}).get("isError"))
    fut = _pool.submit(gate.release if failed else gate.ran, d)
    try:
        fut.result(timeout=_deadline())
    except Exception:  # noqa: BLE001  best effort: the decision is already on the tape
        pass


def response_handler(event: dict, context: Any = None) -> dict:
    mcp = (event or {}).get("mcp") or {}
    resp = mcp.get("gatewayResponse") or {}
    req = mcp.get("gatewayRequest") or {}
    body = resp.get("body")
    try:
        if _is_call(req.get("body")):
            _confirm(req.get("headers"), req["body"], body)
    except Exception:  # noqa: BLE001  the response is the target's own: never lost to a bookkeeping error
        pass
    out: dict[str, Any] = {"body": body, "statusCode": resp.get("statusCode", 200)}
    return {"interceptorOutputVersion": OUTPUT_VERSION, "mcp": {"transformedGatewayResponse": out}}


def handler(event: dict, context: Any = None) -> dict:
    """The one entry point: an event with a `gatewayResponse` is a RESPONSE interceptor, any other a REQUEST."""
    if not isinstance(event, dict) or not isinstance(event.get("mcp") or {}, dict):
        d = Decision(False, "the interceptor event could not be read, so the action was not checked", "unreadable")
        return _short_circuit(_refusal_body(None, d.message()))
    if (event.get("mcp") or {}).get("gatewayResponse") is not None:
        return response_handler(event, context)
    return request_handler(event, context)


__all__ = ["handler", "request_handler", "response_handler", "session_of", "tool_of"]
