"""A stateless MCP server core (Streamable HTTP transport, JSON answers): the protocol, with no tool and no framework.

Built for the public MCP endpoint of splabs.io, and usable by any service that wants to offer read-only tools
to agents. The caller gives the tools (name, description, input schema, an async function that takes the arguments
and returns text or a JSON-able value) and hands every JSON-RPC message posted to its endpoint to `Server.handle`;
the return value is the JSON-RPC answer to send back, or None for a notification (the HTTP answer is then 202 with
no body). No session is kept: every request stands alone, so the server needs no `Mcp-Session-Id` and offers no
server-to-client stream (a GET on the endpoint is answered 405). Standard library only.

    server = Server("splabs", "1.0.0", tools=[Tool("about", "What we do.", {"type": "object", "properties": {}}, about)])
    answer = await server.handle(json_message)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from .client import loads_once

# Newest first: the version a client asks for is echoed when it is one of these, else the newest is offered.
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = -32700, -32600, -32601, -32602, -32603


class ToolError(Exception):
    """Raised by a tool for an answer the agent should read as a failed call (`isError: true`), not a protocol error."""


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    run: Callable[[dict], Awaitable[Any]]
    title: str = ""
    read_only: bool = True

    def listing(self) -> dict:
        notes = {"readOnlyHint": self.read_only, "openWorldHint": False}
        if not self.read_only:
            notes.update(destructiveHint=False, idempotentHint=False)
        out = {"name": self.name, "description": self.description, "inputSchema": self.input_schema,
               "annotations": notes}
        if self.title:
            out["title"] = self.title
            out["annotations"]["title"] = self.title
        return out


def _error(rid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _result(rid, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _check_args(schema: dict, args: dict) -> Optional[str]:
    """The checks every tool shares: an object, no unknown field, the required fields, the declared JSON types."""
    if not isinstance(args, dict):
        return "arguments must be an object"
    props = schema.get("properties", {})
    stray = sorted(k for k in args if k not in props)
    if stray:
        return "unknown argument: " + ", ".join(stray)
    missing = [k for k in schema.get("required", []) if k not in args]
    if missing:
        return "missing argument: " + ", ".join(missing)
    types = {"string": str, "integer": int, "boolean": bool, "object": dict, "array": list}
    for k, v in args.items():
        want = props[k].get("type")
        if want == "integer" and isinstance(v, bool):
            return f"{k} must be an integer"
        if want in types and not isinstance(v, types[want]):
            return f"{k} must be a {want}"
        if want == "string" and len(v) > props[k].get("maxLength", 10_000):
            return f"{k} is too long"
        if "enum" in props[k] and v not in props[k]["enum"]:
            return f"{k} must be one of: " + ", ".join(map(str, props[k]["enum"]))
        if want == "integer" and ("minimum" in props[k] and v < props[k]["minimum"]
                                  or "maximum" in props[k] and v > props[k]["maximum"]):
            return f"{k} must be between {props[k].get('minimum')} and {props[k].get('maximum')}"
    return None


@dataclass
class Server:
    name: str
    version: str
    tools: list = field(default_factory=list)
    instructions: str = ""

    def __post_init__(self):
        self._by_name = {t.name: t for t in self.tools}

    async def handle(self, message: Any) -> Optional[dict]:
        """One posted JSON-RPC message, already parsed. None: it was a notification or a response, nothing to send."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(message.get("id") if isinstance(message, dict) else None, INVALID_REQUEST,
                          "a single JSON-RPC 2.0 message is expected")
        method, rid = message.get("method"), message.get("id")
        if method is None:                       # a response from the client: this server sends no request
            return None
        if "id" not in message:                  # a notification (notifications/initialized, cancelled ...)
            return None
        params = message.get("params") or {}
        if not isinstance(params, dict):
            return _error(rid, INVALID_PARAMS, "params must be an object")
        if method == "initialize":
            asked = params.get("protocolVersion")
            info = {"name": self.name, "version": self.version}
            result = {"protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                      "capabilities": {"tools": {"listChanged": False}}, "serverInfo": info}
            if self.instructions:
                result["instructions"] = self.instructions
            return _result(rid, result)
        if method == "ping":
            return _result(rid, {})
        if method == "tools/list":
            return _result(rid, {"tools": [t.listing() for t in self.tools]})
        if method == "tools/call":
            return _result(rid, await self._call(params)) if params.get("name") in self._by_name else \
                _error(rid, INVALID_PARAMS, f"unknown tool: {params.get('name')}")
        return _error(rid, METHOD_NOT_FOUND, f"method not found: {method}")

    async def _call(self, params: dict) -> dict:
        tool = self._by_name[params["name"]]
        args = params.get("arguments") or {}
        why = _check_args(tool.input_schema, args)
        if why:
            return {"content": [{"type": "text", "text": why}], "isError": True}
        try:
            out = await tool.run(args)
        except ToolError as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
        except Exception:  # noqa: BLE001  a failing tool is a failed call for the agent, never a broken endpoint
            return {"content": [{"type": "text", "text": "the tool failed; try again later"}], "isError": True}
        if isinstance(out, str):
            return {"content": [{"type": "text", "text": out}], "isError": False}
        text = json.dumps(out, ensure_ascii=False, indent=1)
        result = {"content": [{"type": "text", "text": text}], "isError": False}
        if isinstance(out, dict):
            result["structuredContent"] = out
        return result


def parse(body: bytes) -> tuple[Any, Optional[dict]]:
    """The posted body as a message, or (None, the JSON-RPC parse error to send back)."""
    try:
        return loads_once(body), None          # a key written twice is not read: a parse error
    except (ValueError, UnicodeDecodeError):
        return None, _error(None, PARSE_ERROR, "the body is not JSON")
