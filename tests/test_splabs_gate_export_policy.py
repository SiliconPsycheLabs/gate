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
