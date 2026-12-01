"""The gate behind an MCP gateway: the external authorization service a gateway calls before
forwarding each request (`splabs_gate.mcp_authz`), and the HTTP proxy's handling of MCP revision 2026-07-28, which puts
the method and the tool's name in the headers `Mcp-Method` and `Mcp-Name` and removes `Mcp-Session-Id`."""
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from splabs_gate import Gate  # noqa: E402
from splabs_gate.mcp_authz import check, make_handler, session_of  # noqa: E402

OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(name, args=None, mid=1):
    return {"jsonrpc": "2.0", "id": mid, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}


@pytest.fixture()
def authz():
    log = []

    def transport(path, body):
        if not path.endswith("/decide"):
            log.append(("settled", path.rsplit("/", 1)[1]))
            return 200, {"ok": True}
        log.append(("decide", body["tool"], body.get("args"), body.get("session")))
        ok = body["tool"] != "delete_records"
        return 200, {"passes": ok, "reason": "" if ok else "delete_records is closed", "rule": "x", "ref": "r"}

    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler("t", "a", "x-gate-session",
                                                              lambda s: Gate(table="t", session=s, transport=transport)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def ask(body, headers=None, raw=None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else b"")
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/auth/mcp", data, method="POST",
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            r = OPEN.open(req, timeout=10)
            return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())
    yield ask, log
    srv.shutdown()


def test_a_call_the_gate_passes_is_allowed_and_spent(authz):
    ask, log = authz
    st, body = ask(call("read_file", {"path": "a.txt"}), {"Mcp-Method": "tools/call", "Mcp-Name": "read_file"})
    assert st == 200 and body["allowed"]
    assert log[0][:2] == ("decide", "read_file") and ("settled", "ran") in log


def test_a_call_the_gate_refuses_is_stopped_with_its_reason(authz):
    ask, log = authz
    st, body = ask(call("delete_records"), {"Mcp-Method": "tools/call", "Mcp-Name": "delete_records"})
    assert st == 403 and "closed" in body["reason"] and ("settled", "ran") not in log


def test_other_methods_pass_without_a_decision(authz):
    ask, log = authz
    st, _ = ask({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {"Mcp-Method": "tools/list"})
    assert st == 200 and log == []


@pytest.mark.parametrize("headers,body,reason", [
    ({"Mcp-Method": "tools/call", "Mcp-Name": "read_file"}, call("delete_records"), "Mcp-Name header says 'read_file'"),
    ({"Mcp-Method": "tools/list"}, call("delete_records"), "Mcp-Method header says 'tools/list'"),
    ({"Mcp-Method": "tools/call", "Mcp-Name": "read_file"}, None, "did not send the call's body"),
    ({"Mcp-Method": "tools/list"}, None, "did not send the call's body"),      # a header that says "only a list"
    ({}, [call("read_file"), call("delete_records", mid=2)], "batch"),
])
def test_what_the_gate_cannot_tie_to_one_call_is_stopped(authz, headers, body, reason):
    ask, log = authz
    st, out = ask(body, headers)
    assert st == 403 and reason in out["reason"] and not any(x[0] == "decide" for x in log)


@pytest.mark.parametrize("raw", [b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_fi',
                                 b'{"method": "tools/call", "method": "tools/list", "id": 1}'])
def test_a_body_cut_short_or_with_a_key_twice_is_stopped(authz, raw):
    ask, log = authz
    st, out = ask(None, {"Mcp-Method": "tools/call", "Mcp-Name": "read_file"}, raw=raw)
    assert st == 403 and "not one complete JSON message" in out["reason"]


def test_the_session_without_mcp_session_id():
    assert session_of({"Mcp-Session-Id": "old-1", "x-gate-session": "s"}, "x-gate-session") == "old-1"
    assert session_of({"x-gate-session": "task-42"}, "x-gate-session") == "task-42"
    a = session_of({"Authorization": "Bearer secret-a"}, "x-gate-session")
    assert a.startswith("mcp-caller-") and "secret" not in a and a != session_of({"Authorization": "Bearer b"}, None)
    assert session_of({}, "x-gate-session") == "mcp-anonymous"


def test_the_check_reads_the_call_from_the_body():
    assert check({"Mcp-Name": "send"}, json.dumps(call("send", {"to": "x"})).encode()) == (("send", {"to": "x"}), None)
    assert check({}, json.dumps(call("send")).encode())[0] == ("send", {})            # an older client: no headers


def test_the_http_proxy_refuses_headers_that_disagree_and_records_by_session_header():
    from splabs_gate.mcp_http_proxy import make_handler as proxy_handler
    seen, decided = [], []

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            m = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(m["params"]["name"])
            data = json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"ok": True}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()

    def transport(path, body):
        if path.endswith("/decide"):
            decided.append(body.get("session"))
            return 200, {"passes": True, "reason": "", "rule": "", "ref": "r"}
        return 200, {"ok": True}
    px = ThreadingHTTPServer(("127.0.0.1", 0), proxy_handler(f"http://127.0.0.1:{up.server_port}/mcp", "t", "a",
                                                             lambda s: Gate(table="t", session=s, transport=transport)))
    threading.Thread(target=px.serve_forever, daemon=True).start()

    def post(m, h):
        r = OPEN.open(urllib.request.Request(f"http://127.0.0.1:{px.server_port}/mcp", json.dumps(m).encode(),
                                             headers={"Content-Type": "application/json", **h}), timeout=10)
        return json.loads(r.read())
    r = post(call("delete_records"), {"Mcp-Method": "tools/call", "Mcp-Name": "read_file"})
    assert r["result"]["isError"] and "Mcp-Name" in r["result"]["content"][0]["text"] and seen == []
    assert post(call("read_file", mid=2), {"Mcp-Method": "tools/call", "Mcp-Name": "read_file",
                                           "x-gate-session": "task-7"})["result"] == {"ok": True}
    assert seen == ["read_file"] and decided == ["task-7"]
    up.shutdown()
    px.shutdown()
