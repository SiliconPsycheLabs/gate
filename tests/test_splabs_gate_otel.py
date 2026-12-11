"""The gate's decisions sent to an OpenTelemetry receiver as OTLP log records.

Each test runs in a fresh home folder. The receiver is a real HTTP server on this machine that reads every request with
the official OpenTelemetry schema (opentelemetry-proto), so a request the schema refuses fails the test.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

from splabs_gate import cli, local as L, otel as OT  # noqa: E402

json_format = pytest.importorskip("google.protobuf.json_format")
logs_pb = pytest.importorskip("opentelemetry.proto.collector.logs.v1.logs_service_pb2")


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.delenv("SPLABS_GATE_HOME", raising=False)
    for k in ("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_HEADERS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    return h


@pytest.fixture
def receiver():
    got, fail = [], []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            if fail:
                fail.pop()
                self.send_response(503)
                self.end_headers()
                return
            req = json_format.Parse(raw, logs_pb.ExportLogsServiceRequest())     # the official schema reads it
            got.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "req": req, "json": json.loads(raw)})
            body = b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", got, fail
    srv.shutdown()


def decide(i, outcome="pass", home_dir=""):
    L.record({"ts": f"2026-12-11T10:00:0{i}.000+00:00", "agent": "claude-code", "session": "s1", "cwd": "/w",
              "tool": "Bash", "door": "Bash", "args": {"command": f"cat {home_dir}/notes/{i}.txt"}, "outcome": outcome,
              "rule": "" if outcome == "pass" else "Bash.command", "reason": "" if outcome == "pass" else "a person confirms",
              "mode": "enforce", "answered": "none", "layer": "owner", "table_name": "coding", "table_version": 3})


def records(got):
    return [r for g in got for rl in g["json"]["resourceLogs"] for sl in rl["scopeLogs"] for r in sl["logRecords"]]


def attrs(rec):
    return {a["key"]: next(iter(a["value"].values())) for a in rec["attributes"]}


def test_local_decisions_reach_the_receiver_after_consent_only(home, receiver):
    url, got, _ = receiver
    decide(0)                                                    # before consent: never sent
    OT.enable(url, {"x-api-key": "k1"}, include_args=True)
    decide(1, home_dir=str(home))
    decide(2, "nopass")
    out = OT.send()
    assert out == {"sent": 2, "rejected_by_receiver": 0, "status": "done"}
    assert got[0]["path"] == "/v1/logs" and got[0]["headers"]["x-api-key"] == "k1"
    r1, r2 = records(got)
    a1, a2 = attrs(r1), attrs(r2)
    assert a1["event.name"] == "splabs.gate.decision" and a1["gen_ai.tool.name"] == "Bash"
    assert a1["gen_ai.agent.name"] == "claude-code" and a1["splabs.gate.outcome"] == "pass"
    assert a1["splabs.gate.table.name"] == "coding" and a1["splabs.gate.table.version"] == "3"
    assert '"cat ~/notes/1.txt"' in a1["splabs.gate.action"]          # the home folder is written ~
    assert r1["severityText"] == "INFO" and r2["severityText"] == "WARN"
    assert a2["splabs.gate.reason"] == "a person confirms" and r2["body"]["stringValue"] == "Bash: nopass (a person confirms)"
    assert r1["timeUnixNano"] == "1796983201000000000"
    res = {a["key"]: a["value"]["stringValue"] for a in got[0]["json"]["resourceLogs"][0]["resource"]["attributes"]}
    assert res["service.name"] == "splabs-gate" and len(res["service.instance.id"]) == 12
    assert OT.send()["sent"] == 0                                # nothing twice


def test_no_args_leaves_the_call_out(home, receiver):
    url, got, _ = receiver
    OT.enable(url, {}, include_args=False)
    decide(1)
    OT.send()
    assert "splabs.gate.action" not in attrs(records(got)[0])


def test_a_refused_batch_is_sent_again_and_nothing_is_lost(home, receiver):
    url, got, fail = receiver
    OT.enable(url, {}, include_args=True)
    decide(1)
    fail.append(1)
    out = OT.send()
    assert out["sent"] == 0 and out["status"].startswith("stopped: the receiver answered HTTP 503")
    assert OT.send()["sent"] == 1 and len(records(got)) == 1


def test_off_forgets_the_keys(home, receiver):
    url, _, _ = receiver
    OT.enable(url, {"authorization": "Bearer x"}, include_args=True)
    OT.disable()
    st = OT.state()
    assert st["enabled"] is False and "headers" not in st
    assert OT.send()["sent"] == 0


def test_the_account_tape_is_sent_oldest_first_from_consent_on(home, receiver, monkeypatch):
    url, got, _ = receiver
    tape = [{"id": i, "ts": f"2026-12-11T10:00:0{i % 10}+00:00", "agent": "agent-a", "session_id": 7, "door": "pay",
             "outcome": "pass" if i % 2 else "nopass", "rule": "", "reason": "", "table_name": "payments",
             "table_version": "2", "ref": f"r{i}", "source": "sdk", "watch": None, "action_text": f"pay(id={i})"}
            for i in range(1, 451)]
    real = OT.post

    def fake(u, headers, body, method="POST"):
        if method == "GET":
            assert headers["Authorization"] == "Bearer psa_gate_k"
            before = int(u.split("before=")[1]) if "before=" in u else None
            rows = [r for r in reversed(tape) if before is None or r["id"] < before][:200]
            return 200, {"items": rows, "next_before": rows[-1]["id"] if len(rows) == 200 else None}
        return real(u, headers, body, method)
    monkeypatch.setattr(OT, "post", fake)
    OT.enable(url, {}, include_args=True, source="account", url="https://splabs.example", key="psa_gate_k")
    assert OT.state()["after"] == 450
    tape += [{**tape[0], "id": i, "ref": f"r{i}", "action_text": f"pay(id={i})"} for i in range(451, 454)]
    out = OT.send()
    assert out["sent"] == 3
    assert [attrs(r)["splabs.gate.ref"] for r in records(got)] == ["r451", "r452", "r453"]
    assert attrs(records(got)[0])["splabs.gate.session"] == "tape:7"


def test_the_cli_needs_a_person(home, receiver, monkeypatch, capsys):
    url, got, _ = receiver
    decide(1)
    monkeypatch.setenv("CLAUDECODE", "1")                        # a coding agent cannot turn the export on
    assert cli.main(["otel", "on", "--endpoint", url]) == 1
    assert OT.state().get("enabled") is not True and "Refused" in capsys.readouterr().err
    assert cli.main(["otel", "status"]) == 0 and "OFF" in capsys.readouterr().out


def test_the_endpoint_and_headers_follow_the_opentelemetry_names(monkeypatch):
    assert OT.logs_url("http://h:4318") == "http://h:4318/v1/logs"
    assert OT.logs_url("http://h:4318/v1/logs/") == "http://h:4318/v1/logs"
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")
    assert OT.default_endpoint() == "http://collector:4318"
    assert OT.parse_headers(["a=1,b = 2", "c=x=y"]) == {"a": "1", "b": "2", "c": "x=y"}
