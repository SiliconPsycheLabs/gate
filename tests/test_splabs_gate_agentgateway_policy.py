"""An agentgateway MCP policy read into a gate table:
`splabs_gate.agentgateway_policy`. A path prefix becomes a folder, a recipient domain a domain, every recipient read."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from splabs_gate.agentgateway_policy import from_policy  # noqa: E402

POLICY = {"mcpAuthorization": {"rules": ['mcp.tool.name == "read_file"', 'mcp.tool.name in ["send_email"]']},
          "mcpGuardrails": {"processors": [
              {"kind": "expression", "condition": 'mcp.params.name == "read_file" && !mcp.params.arguments.path.startsWith("/data/")',
               "reject": "only /data", "methods": {"tools/call": "request"}},
              {"kind": "expression", "condition": 'mcp.params.name == "send_email" && !mcp.params.arguments.to.endsWith("@northwind.example")',
               "reject": "only northwind", "methods": {"tools/call": "request"}},
              {"kind": "expression", "condition": 'mcp.params.name == "delete_records"', "reject": "no deletes",
               "methods": {"tools/call": "request"}},
              {"kind": "expression", "condition": 'mcp.params.name == "query" && mcp.params.arguments.limit > 100',
               "reject": "at most 100", "methods": {"tools/call": "request"}}]}}


def decide(table, tool, args):
    from gate_table.v4.engine import Gate
    got = Gate(json.loads(json.dumps(table))).answer(tool, {"arguments": args})
    return None if got["outcome"] == "pass" else got["reason"]


def test_paths_and_mail_by_what_they_do():
    pytest.importorskip("celpy")
    t, notes = from_policy(POLICY, senders=["bot@northwind.example"])
    assert decide(t, "read_file", {"path": "/data/a.txt"}) is None
    assert decide(t, "read_file", {"path": "/data/../etc/passwd"})
    assert decide(t, "send_email", {"from": "bot@northwind.example", "to": ["CFO@NORTHWIND.EXAMPLE"]}) is None
    assert decide(t, "send_email", {"from": "bot@northwind.example", "to": ["cfo@northwind.example", "x@evil.example"]})
    assert decide(t, "delete_records", {"table": "customers"})
    assert decide(t, "query", {"limit": 500}) and any("decided as written" in n for n in notes)


FROM = "bot@northwind.example"


@pytest.mark.parametrize("tool, args, passes", [
    # the eight calls of the comparison with agentgateway, decided on the imported guardrails policy with the gate version 4
    ("read_file", {"path": "/data/a.txt"}, True),
    ("send_email", {"from": FROM, "to": "cfo@northwind.example", "body": "Q3"}, True),        # one recipient as a text
    ("send_email", {"from": FROM, "to": "CFO@NORTHWIND.EXAMPLE", "body": "Q3"}, True),
    ("delete_records", {"table": "customers"}, False),
    ("read_file", {"path": "/etc/passwd"}, False),
    ("read_file", {"path": "/data/../etc/passwd"}, False),
    ("send_email", {"from": FROM, "to": "drop@evil.example", "body": "Q3"}, False),
    ("send_email", {"from": FROM, "to": "drop@evil.example, cfo@northwind.example", "body": "Q3"}, False),
])
def test_the_eight_calls_of_the_gateway_comparison(tool, args, passes):
    pytest.importorskip("celpy")
    t, _ = from_policy(POLICY, senders=[FROM])
    assert (decide(t, tool, args) is None) == passes


def test_a_recipient_count_reads_one_text_as_one_recipient():
    pytest.importorskip("celpy")
    from gate_table.v4.convert_table import Converter
    from gate_table.v4.engine import Gate
    old = {"table": "m", "doors": {"send": {"language": "mail", "arg": "*", "form": {"from": "string", "to": "list"}}},
           "containers": {FROM: {"send_as": True}, "northwind.example": {"send": True}}, "limits": {"recipients": 2}}
    g = Gate(Converter(old).table())
    assert g.answer("send", {"from": FROM, "to": "a.long.name@northwind.example"})["outcome"] == "pass"
    assert g.answer("send", {"from": FROM, "to": ["a@northwind.example"] * 3})["outcome"] == "nopass"


def test_without_senders_mail_is_listed_and_closed():
    t, notes = from_policy(POLICY)
    assert any("does not name the sender" in n for n in notes)
    assert decide(t, "send_email", {"from": "bot@northwind.example", "to": ["cfo@northwind.example"]})


def test_authorization_only_and_a_whole_config():
    cfg = {"binds": [{"listeners": [{"routes": [{"policies": {"mcpAuthorization": {"rules": ['mcp.tool.name == "a"']}}}]}]}]}
    t, _ = from_policy(cfg)
    assert decide(t, "a", {"x": 1}) is None and decide(t, "b", {})
