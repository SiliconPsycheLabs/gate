"""The gate behind an MCP gateway: an external authorization service (the Envoy `ext_authz` HTTP convention, which
agentgateway's `extAuthz` policy, Envoy and Istio speak). The gateway sends each request it receives, headers and body,
to this service before forwarding it; an answer 200 lets it through, any other status stops it there.

    python -m splabs_gate.mcp_authz --table T [--port 9000] [--agent A] [--session-header x-gate-session]

What is decided. Every `tools/call` goes to the gate (`Gate.decide`, the hosted action manager); every other MCP
method passes. A call is decided on its body, the part the server runs; since MCP revision 2026-07-28 the client also
writes the method and the tool's name in the headers `Mcp-Method` and `Mcp-Name`, and a gateway routes and checks on
them, so a call whose headers and body disagree does not pass: the gate and the server must be talking about the same
call. A request whose body did not reach this service does not pass, whatever its headers claim (the gateway must be set
to include it: agentgateway `includeRequestBody`, at least as large as the calls; a gateway set without it lets no
MCP request through, which is how the omission shows), and neither does a body cut short, a batch
holding a call, or JSON that writes a key twice (`loads_once`).

Whose conversation. Revision 2026-07-28 removed `Mcp-Session-Id`. The session the gate records a call under is, in
order: `Mcp-Session-Id` when an older client still sends it; the header named by `--session-header`, set by the
agent's host; else one session per caller, from a digest of its `Authorization` header (never the value itself).

A call that passes is reported as run at once: the gateway forwards it and this service never sees the answer, so an
opening the gate gave once is spent here, not left for a second call. The gateway must send to this service the headers
`mcp-method`, `mcp-name`, `mcp-session-id`, the session header and `authorization`, and the body. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .client import Gate, loads_once

NO_BODY = ("the gateway did not send the call's body: the gate decides on the arguments the server will run, so the "
           "gateway must include the request body (agentgateway: extAuthz includeRequestBody)")
UNREADABLE = "the request body is not one complete JSON message (cut short, or a key written twice): it is not decided"
BATCH = "a batch holding a tool call is not decided: send each call on its own"
MISMATCH = "the {h} header says {a!r} and the body says {b!r}: the gateway and the server would not see the same call"


def session_of(headers, session_header: str | None) -> str:
    """The session a call is recorded under, from the request's headers (any mapping with case-insensitive `get`)."""
    old = headers.get("Mcp-Session-Id")
    if old:
        return str(old)
    if session_header and headers.get(session_header):
        return str(headers.get(session_header))
    auth = headers.get("Authorization")
    if auth:
        return "mcp-caller-" + hashlib.sha256(str(auth).encode()).hexdigest()[:16]
    return "mcp-anonymous"


def check(headers, body: bytes | None):
    """(None, None) when the request is not a tool call and passes; (call, None) for a tool call to decide, as
    (name, arguments); (None, reason) when it must not pass whatever the gate says."""
    method_h, name_h = headers.get("Mcp-Method"), headers.get("Mcp-Name")
    if not body:                                # whatever the headers claim: a header is what a request says of itself
        return None, NO_BODY
    try:
        msg = loads_once(body)
    except (ValueError, UnicodeDecodeError):
        return None, UNREADABLE
    if isinstance(msg, list):
        if any(isinstance(m, dict) and m.get("method") == "tools/call" for m in msg):
            return None, BATCH
        return None, None
    if not isinstance(msg, dict):
        return None, UNREADABLE
    method = msg.get("method")
    if method_h is not None and method_h != method:
        return None, MISMATCH.format(h="Mcp-Method", a=method_h, b=method)
    if method != "tools/call":
        return None, None
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    name = params.get("name")
    if not isinstance(name, str) or not name:
        return None, "a tool call that names no tool"
    if name_h is not None and name_h != name:
        return None, MISMATCH.format(h="Mcp-Name", a=name_h, b=name)
    args = params.get("arguments") or {}
    if not isinstance(args, dict):
        return None, "a tool call whose arguments are not an object"
    return (name, args), None


def make_handler(table: str, agent: str, session_header: str | None = "x-gate-session", gate_factory=None):
    gates = {}

    def gate_for(session: str):
        if session not in gates:
            gates[session] = (gate_factory or (lambda s: Gate(table=table, session=s, agent=agent)))(session)
        return gates[session]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _answer(self, status: int, reason: str | None = None):
            data = json.dumps({"allowed": status == 200, **({"reason": reason} if reason else {})}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            if reason:
                self.send_header("x-gate-reason", reason.encode("ascii", "replace").decode()[:500])
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _decide(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) or None
            call, refused = check(self.headers, body)
            if refused:
                return self._answer(403, refused)
            if call is None:
                return self._answer(200)
            gate = gate_for(session_of(self.headers, session_header))
            d = gate.decide(call[0], {"arguments": call[1]})
            if not d.passes:
                return self._answer(403, d.message())
            gate.ran(d)                             # forwarded by the gateway: an opening given once is spent now
            return self._answer(200)

        do_POST = _decide

        def do_GET(self):                           # a GET carries no call (2026-07-28: the endpoint answers 405)
            self._answer(200)

        do_DELETE = do_GET

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--table", required=True)
    ap.add_argument("--agent", default="mcp-gateway")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--session-header", default="x-gate-session")
    a = ap.parse_args(argv)
    ThreadingHTTPServer((a.host, a.port), make_handler(a.table, a.agent, a.session_header)).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
