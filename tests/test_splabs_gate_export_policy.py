"""A gate table written in a vendor's own rule language where it states the rule exactly: `splabs_gate.export_policy`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from splabs_gate.export_policy import to_agentgateway, to_claude_code  # noqa: E402

TABLE = {"table": "t", "doors": {
    "read_file": {"form": {"arguments": "object"}, "requires": [{"if": "expr", "expr": "true", "else": "x"}]},
    "list_files": {"form": {"arguments": "object"}},
    "delete_records": {"form": {"arguments": "object"}, "closed": "no deletes"},
    "pay": {"form": {"arguments": "object"}, "closed": "money out", "lock": "money_out"}}}


def test_agentgateway_allows_by_name_what_is_not_closed():
    out, notes = to_agentgateway(TABLE)
    assert out == {"mcpAuthorization": {"rules": ['mcp.tool.name == "list_files"', 'mcp.tool.name == "read_file"']}}
    assert any(n.startswith("read_file") and "decided by the gate" in n for n in notes)
    assert any("delete_records" in n and "pay" in n for n in notes)


def test_claude_code_denies_what_is_closed():
    out, notes = to_claude_code(TABLE, "mcp__files__")
    assert out == {"permissions": {"deny": ["mcp__files__delete_records", "mcp__files__pay"]}}
    assert notes == ["mcp__files__read_file: decided by the gate's hook (its arguments)"]


# Version 4 (`tools`): the format of every table the gate reads since 2026-12-04. The tests above keep the earlier
# format, which `agentgateway_policy` still writes before its conversion.
V4 = {"gate": 4, "table": "t4", "tools": {
    "read_file": {"fields": {"path": {"rules": [{"allow": {"starts_with": "/srv/"}}]}}},
    "list_files": {"fields": {"dir": {"any": True}}},
    "send_mail": {"fields": {"to": {"any": True}}, "ask": "mail goes out after a person reads it"},
    "delete_records": {"fields": {"id": {"any": True}}, "closed": "no deletes"},
    "pay": {"fields": {"id": {"any": True}}, "closed": "money out", "opened_by": ["finance_lead"]}}}


def test_v4_agentgateway_allows_by_name_what_is_not_closed():
    out, notes = to_agentgateway(V4)
    assert out == {"mcpAuthorization": {"rules": ['mcp.tool.name == "list_files"', 'mcp.tool.name == "read_file"',
                                                  'mcp.tool.name == "send_mail"']}}
    # every open tool of version 4 is decided on its arguments (an undeclared argument does not pass)
    assert {n.split(":")[0] for n in notes if "decided by the gate" in n} == {"list_files", "read_file", "send_mail"}
    assert any(n.startswith("send_mail") and "every call goes to a person" in n for n in notes)
    assert any(n.startswith("pay:") and "finance_lead" in n and "does not pass this rule" in n for n in notes)
    assert "closed by name at the gateway, and not listed: delete_records, pay" in notes


def test_v4_claude_code_denies_what_is_closed():
    out, notes = to_claude_code(V4, "mcp__files__")
    assert out == {"permissions": {"deny": ["mcp__files__delete_records", "mcp__files__pay"]}}
    assert "mcp__files__read_file: decided by the gate's hook (its arguments)" in notes
    assert any("does not name is refused by the gate's hook" in n for n in notes)


def test_a_table_without_tools_is_refused():
    import pytest
    for f in (to_agentgateway, to_claude_code):
        with pytest.raises(ValueError):
            f({"gate": 4, "table": "x"})
