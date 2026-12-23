"""The SDK's adapter for SocTalk (splabs_gate/soctalk.py): SocTalk's signed request, the real engine with the
SOC table (examples/soc.json) behind a fake transport, an invented company."""
import hashlib
import hmac
import json
import sys
import threading
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT)]
pytest.importorskip("celpy")
from splabs_gate.client import GateUnreachable  # noqa: E402
from splabs_gate.sender import Sender  # noqa: E402
from splabs_gate.soctalk import NotRun, SocTalk, make_handler  # noqa: E402

TABLE = json.loads((ROOT / "examples/soc.json").read_text())
SECRET = "s3cret"
CASE = "11111111-1111-1111-1111-111111111111"
RECORDS = {"case": {CASE: {"state": "open"}}, "gate_rate": {"tool": {"passed_last_hour": 0}},
           "asset": {"lap-114": {"role": "laptop", "criticality": "low"}, "dc-01": {"role": "domain_controller", "criticality": "high"},
                     "erp-01": {"role": "server", "criticality": "high"}}}


class Setup:
    def __init__(self, tmp_path, **kw):
        self.down, self.did, self.fail, self.state = False, [], None, None
        self.sender = Sender(table="soc_response", read=lambda q: RECORDS[q[1]].get(q[2]), transport=self.gate)
        self.s = SocTalk(SECRET, self.sender, self.do, str(tmp_path / "done.db"), **kw)

    def gate(self, path, body):
        from gate_table import manager
        from gate_table.view import SentView
        if self.down:
            raise GateUnreachable("no route")
        if not path.endswith("/action"):
            return 200, {"ok": True}
        view = SentView(body.get("objects") or {})
        rec, _ = manager.decide(TABLE, {"tool": body["tool"], "args": body["args"]}, view, self.state)
        if view.missing:
            return 200, {"ref": uuid.uuid4().hex, "passes": False, "rule": "not_sent", "reason": "", "wanted": json.loads(json.dumps(view.wanted))}
        return 200, {"ref": uuid.uuid4().hex, "passes": rec["outcome"] == "pass", "reason": rec["reason"], "rule": rec["rule"]}

    def do(self, action, args):
        if self.fail:
            raise self.fail
        self.did.append((action, args))

    def post(self, action="isolate_host", run="r1", secret=SECRET, entities=(), **params):
        raw = json.dumps({"action": action, "envelope": {"investigation_id": CASE, "run_id": run, "entities": list(entities)},
                          "playbook": {"id": "p", "version": 1}, "params": params}, sort_keys=True, separators=(",", ":")).encode()
        return self.s.handle(raw, "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest())


@pytest.fixture
def t(tmp_path):
    return Setup(tmp_path)


def test_an_action_the_rules_pass_runs_once(t):
    status, out = t.post(target="lap-114")
    assert status == 200 and out["ran"] and out["ref"]
    assert t.did == [("isolate_host", {"target": "lap-114", "case_id": CASE})]
    again = t.post(target="lap-114")
    assert again == (200, {"ran": True, "ref": out["ref"], "repeated": True}) and len(t.did) == 1
    assert t.post(target="lap-114", run="r2")[0] == 200 and len(t.did) == 2


@pytest.mark.parametrize("action,target,why", [("isolate_host", "dc-01", "never isolated"), ("isolate_host", "erp-01", "a person decides"),
                                               ("isolate_host", "host-77", "no such machine"), ("wipe_host", "lap-114", "not in the table")])
def test_an_action_the_rules_do_not_pass_never_runs(t, action, target, why):
    status, out = t.post(action=action, target=target)
    assert status == 403 and why in out["reason"] and not t.did


def test_a_refused_action_a_person_then_opens_passes_on_the_next_try(t):
    from gate_table import manager
    from gate_table.view import SentView
    assert t.post(target="erp-01")[0] == 403
    objects = {"answers": [{"q": ["record", k, i], "a": r} for k, v in RECORDS.items() for i, r in v.items()]}
    got = manager.open_once(TABLE, "isolate_host", {"target": "erp-01", "case_id": CASE}, "soc_lead", SentView(objects))
    t.state = got[-1] if isinstance(got, tuple) else got
    assert t.post(target="erp-01")[0] == 200 and len(t.did) == 1


def test_a_bad_or_missing_signature_is_refused(t):
    assert t.post(secret="other", target="lap-114")[0] == 401
    assert t.s.handle(b"{}", "")[0] == 401 and t.s.handle(b"{}", "sha256=\u00e9")[0] == 401 and not t.did


def test_a_key_written_twice_is_refused(t):
    raw = b'{"action":"isolate_host","action":"wipe","params":{},"envelope":{}}'
    assert t.s.handle(raw, "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest())[0] == 422


def test_a_gate_that_does_not_answer_lets_nothing_through_and_is_asked_again(t):
    t.down = True
    assert t.post(target="lap-114")[0] == 503 and not t.did
    t.down = False
    assert t.post(target="lap-114")[0] == 200


def test_an_action_whose_end_is_not_known_is_not_repeated(t):
    t.fail = TimeoutError("the EDR did not answer")
    status, out = t.post(target="lap-114")
    assert status == 502
    t.fail = None
    assert t.post(target="lap-114")[0] == 409 and not t.did
    t.s.forget(out["digest"])
    assert t.post(target="lap-114")[0] == 200


def test_an_action_that_certainly_did_not_run_is_asked_again(t):
    t.fail = NotRun("the EDR refused the login")
    assert t.post(target="lap-114")[0] == 502
    t.fail = None
    assert t.post(target="lap-114")[0] == 200


def test_the_target_from_the_alert_only_when_there_is_one(tmp_path):
    t = Setup(tmp_path, from_entity={"target": "host"})
    one, two = {"type": "host", "value": "lap-114"}, {"type": "host", "value": "dc-01"}
    assert t.post(entities=[one, one])[0] == 200 and t.did[0][1]["target"] == "lap-114"
    assert t.post(entities=[one, two])[0] == 422 and t.post(entities=[])[0] == 422 and len(t.did) == 1
    assert t.post(entities=[two], target="lap-114", run="r2")[0] == 200      # the playbook's own target is kept


def test_a_case_that_is_not_the_requests_is_refused(t):
    assert t.post(target="lap-114", case_id="another")[0] == 422


def test_the_same_request_many_times_at_once_runs_once(t):
    got = []
    ts = [threading.Thread(target=lambda: got.append(t.post(target="lap-114")[0])) for _ in range(8)]
    [x.start() for x in ts], [x.join() for x in ts]
    assert len(t.did) == 1 and set(got) <= {200, 409} and 200 in got


def test_over_http(t):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(t.s))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        raw = json.dumps({"action": "isolate_host", "envelope": {"investigation_id": CASE, "run_id": "h"}, "params": {"target": "dc-01"}}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/", raw, {"X-SocTalk-Signature": "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10)
        assert e.value.code == 403 and e.value.headers["X-Request-Id"] and "never isolated" in json.loads(e.value.read())["reason"]
    finally:
        srv.shutdown()


def test_no_secret_or_no_file_is_refused(tmp_path):
    for kw in ({"secret": ""}, {"done": ":memory:"}, {"done": ""}):
        with pytest.raises(ValueError):
            SocTalk(**{"secret": "x", "sender": None, "do": None, "done": str(tmp_path / "d"), **kw})
