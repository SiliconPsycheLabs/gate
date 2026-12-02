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
    from gate_table.engine import Gate
    from gate_table.reader_mail import read_mail
    from gate_table.reader_path import read_path_read, read_path_write
    if tool not in table["doors"]:
        return f"{tool}: no door"
    g = Gate(json.loads(json.dumps(table)), readers={"path_read": read_path_read, "path_write": read_path_write, "mail": read_mail})
    a = {"arguments": args}
    return g.form(tool, a) or g.decide(tool, a, None)


def test_paths_and_mail_by_what_they_do():
    pytest.importorskip("celpy")
    t, notes = from_policy(POLICY, senders=["bot@northwind.example"])
    assert decide(t, "read_file", {"path": "/data/a.txt"}) is None
    assert decide(t, "read_file", {"path": "/data/../etc/passwd"})
    assert decide(t, "send_email", {"from": "bot@northwind.example", "to": ["CFO@NORTHWIND.EXAMPLE"]}) is None
    assert decide(t, "send_email", {"from": "bot@northwind.example", "to": ["cfo@northwind.example", "x@evil.example"]})
    assert decide(t, "delete_records", {"table": "customers"})
    assert decide(t, "query", {"limit": 500}) and any("decided as written" in n for n in notes)


def test_without_senders_mail_is_listed_and_closed():
    t, notes = from_policy(POLICY)
    assert any("does not name the sender" in n for n in notes)
    assert decide(t, "send_email", {"from": "bot@northwind.example", "to": ["cfo@northwind.example"]})


def test_authorization_only_and_a_whole_config():
    cfg = {"binds": [{"listeners": [{"routes": [{"policies": {"mcpAuthorization": {"rules": ['mcp.tool.name == "a"']}}}]}]}]}
    t, _ = from_policy(cfg)
    assert decide(t, "a", {"x": 1}) is None and decide(t, "b", {})
