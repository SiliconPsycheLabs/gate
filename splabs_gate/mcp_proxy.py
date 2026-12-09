"""The gate in front of any MCP server (stdio). Every MCP client (Claude Desktop, Cursor, Windsurf, Claude Code, an
agent framework) can be pointed at this proxy instead of the server: messages pass through unchanged, except each
`tools/call`, which is sent to the gate first. If it passes it goes on to the server; if not, the client gets a tool
result with `isError: true` and the gate's reason, and the server never sees the call.

    python -m splabs_gate.mcp_proxy --table files_agent [--session S] [--agent A] -- <server command> [args...]

In an MCP client's configuration, the server's command becomes `python` with these arguments, e.g.

    {"command": "python", "args": ["-m", "splabs_gate.mcp_proxy", "--table", "files_agent", "--",
                                   "npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"],
     "env": {"GATE_TOKEN": "psa_gate_..."}}

The table's tools are the server's tools, their arguments under `arguments` (the console compiles a table from the
server's `tools/list`; `python -m splabs_gate.mcp_proxy --list-tools -- <server command>` prints it). Stdio framing:
one JSON-RPC message per line.

The tool pin (`--pin`, gate version 4): the proxy reads the server's answers to `tools/list` as they pass and sends,
with each call, the digest of the definition of the called tool as the field `definition`, beside `arguments` (see
`definition_digest`). A table compiled with pins from the server's `tools/list`
declares that field on each tool with one line, `equals` the digest the table was signed with (`pin_spec`): a tool
whose description or schema changed after approval is stopped until a person compiles and signs the table again, and a
call made before the proxy saw the tool listed carries no digest and does not pass. The gate remembers nothing for
this: it compares one field of the action with one line of the table. Without `--pin` the field is not sent, since a
version 4 table refuses an argument its tool does not declare. With `--server-name N`, calls are decided as
`N/<tool>`, for a table that holds the tools of several servers.

What the proxy cannot decide it does not send (`gated_message`): a line that is not one JSON value, or that writes a
key twice in one object (parsers disagree on which of the two counts, so the server could run a value the gate never
saw), a batch that holds a `tools/call`, and a `tools/call` without an id. The client gets a JSON-RPC error instead.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading

from .client import Gate, loads_once

# The same function is in the earlier table compiler (`mcp_table.py`); tests keep the two equal.
DEFINITION_KEYS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def definition_digest(tool: dict) -> str:
    """The digest of one tool as the server declares it in `tools/list`: 32 hex characters."""
    canon = {k: tool[k] for k in DEFINITION_KEYS if k in tool}
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()[:32]


DEFINITION = "definition"      # the field a pinned table declares on each tool, beside `arguments`
PIN_CHANGED = ("the tool's definition is not the one this table was signed with: a person compiles and signs the "
               "table again")


def pin_spec(tool: dict) -> dict:
    """The field spec of version 4 that pins one tool: the digest of its definition, required, equal to the one the
    table was signed with (a plain `equals` line, compared as written)."""
    return {"type": "string", "required": True, "else": PIN_CHANGED,
            "rules": [{"allow": {"equals": definition_digest(tool)}, "case": "exact"}]}


UNREADABLE = ("the message is not sent to the server: it is not one JSON value, or it writes a key twice in one object, "
              "and the server could read it otherwise than the gate")
BATCH = "a batch that holds a tools/call is not sent to the server: send each call on its own, so the gate decides it"
NO_ID = "a tools/call without an id is not sent to the server: the gate decides requests, and this one has no id"


def _id_of(raw):
    try:
        m = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return m.get("id") if isinstance(m, dict) else None


def _error(msg_id, code: int, text: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}


def _is_call(m) -> bool:
    return isinstance(m, dict) and m.get("method") == "tools/call"


def gated_message(raw):
    """(message, None) when the proxy may decide and forward it; (None, reply) when it must not send it, `reply` being
    the JSON-RPC error to give back (an empty list when nobody in a batch has an id to answer)."""
    try:
        msg = loads_once(raw)
    except (ValueError, UnicodeDecodeError):
        return None, _error(_id_of(raw), -32700, UNREADABLE)
    if isinstance(msg, list) and any(_is_call(m) for m in msg):
        return None, [_error(m.get("id"), -32600, BATCH) for m in msg if isinstance(m, dict) and "id" in m]
    if _is_call(msg) and "id" not in msg:
        return None, _error(None, -32600, NO_ID)
    return msg, None


def _write(stream, lock, msg) -> None:
    data = (json.dumps(msg, ensure_ascii=False) + "\n").encode()
    with lock:
        stream.write(data)
        stream.flush()


class Proxy:
    def __init__(self, gate: Gate, server_cmd: list[str], client_in=None, client_out=None, server_name: str = "",
                 pin: bool = False):
        self.gate = gate
        self.server_name = server_name
        self.pin = pin                      # send the digest of the called tool's definition (`definition`)
        self.definitions = {}               # tool name -> digest of its definition, from the server's last tools/list
        self.server = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.cin = client_in or sys.stdin.buffer
        self.cout = client_out or sys.stdout.buffer
        self.out_lock, self.srv_lock = threading.Lock(), threading.Lock()
        self.waiting = {}                   # request id -> the decision of a call that went to the server

    def call_args(self, name: str, arguments) -> dict:
        """What the gate decides for one call: its arguments, and with the pin the digest of the tool's definition as
        the server last listed it (none when the server has not listed it: a pinned table then refuses the call)."""
        args = {"arguments": arguments or {}}
        if self.pin and name in self.definitions:
            args[DEFINITION] = self.definitions[name]
        return args

    def _from_client(self) -> None:
        for line in self.cin:
            if not line.strip():
                continue
            msg, refused = gated_message(line)
            if refused is not None:                  # never forwarded: what the gate cannot decide does not run
                if refused:
                    _write(self.cout, self.out_lock, refused)
                continue
            if isinstance(msg, dict) and msg.get("method") == "tools/call" and "id" in msg:
                p = msg.get("params") or {}
                name = str(p.get("name", ""))
                d = self.gate.decide(f"{self.server_name}/{name}" if self.server_name else name,
                                     self.call_args(name, p.get("arguments")))
                if not d.passes:
                    _write(self.cout, self.out_lock, {"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "content": [{"type": "text", "text": d.message()}], "isError": True}})
                    continue
                self.waiting[json.dumps(msg["id"])] = d
            _write(self.server.stdin, self.srv_lock, msg)
        self.server.stdin.close()

    def _from_server(self) -> None:
        for line in self.server.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                with self.out_lock:
                    self.cout.write(line)
                    self.cout.flush()
                continue
            tools = (msg.get("result") or {}).get("tools") if isinstance(msg, dict) and isinstance(msg.get("result"), dict) else None
            if isinstance(tools, list):     # an answer to tools/list: what the agent will call from now on
                for t in tools:
                    if isinstance(t, dict) and isinstance(t.get("name"), str):
                        self.definitions[t["name"]] = definition_digest(t)
            if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
                d = self.waiting.pop(json.dumps(msg["id"]), None)
                if d is not None:
                    failed = "error" in msg or bool((msg.get("result") or {}).get("isError"))
                    (self.gate.release(d) if failed else self.gate.ran(d))
            _write(self.cout, self.out_lock, msg)

    def run(self) -> int:
        t = threading.Thread(target=self._from_server, daemon=True)
        t.start()
        self._from_client()
        t.join()
        return self.server.wait()


def list_tools(server_cmd: list[str]) -> dict:
    """Ask the server what it declares (initialize, then tools/list) and return the answer."""
    p = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def ask(msg):
        p.stdin.write((json.dumps(msg) + "\n").encode())
        p.stdin.flush()
        while True:
            r = json.loads(p.stdout.readline())
            if r.get("id") == msg.get("id"):
                return r
    ask({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "splabs-gate", "version": "0.1"}}})
    p.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
    p.stdin.flush()
    tools, cursor = [], None
    while True:
        r = ask({"jsonrpc": "2.0", "id": 2 + len(tools), "method": "tools/list", "params": {"cursor": cursor} if cursor else {}})
        tools += r.get("result", {}).get("tools", [])
        cursor = r.get("result", {}).get("nextCursor")
        if not cursor:
            break
    p.terminate()
    return {"tools": tools}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        print("usage: python -m splabs_gate.mcp_proxy --table T [--session S] [--agent A] -- <server command>", file=sys.stderr)
        return 2
    i = argv.index("--")
    ap = argparse.ArgumentParser(prog="splabs_gate.mcp_proxy")
    ap.add_argument("--table")
    ap.add_argument("--session")
    ap.add_argument("--agent", default="mcp-agent")
    ap.add_argument("--server-name", default="", help="decide calls as <name>/<tool> (a table compiled with server=name)")
    ap.add_argument("--agent-key-env", default="", help="the variable that holds the key of a registered agent (default: "
                    "SPLABS_GATE_AGENT_KEY); with it the gate uses that agent's table, and --table may be left out")
    ap.add_argument("--pin", action="store_true", help="send the digest of each called tool's definition as the field "
                    "`definition`, for a table compiled with pins")
    ap.add_argument("--list-tools", action="store_true")
    a = ap.parse_args(argv[:i])
    if a.list_tools:
        print(json.dumps(list_tools(argv[i + 1:]), indent=1))
        return 0
    gate = Gate(table=a.table, session=a.session, agent=a.agent, agent_key=os.environ.get(a.agent_key_env) if a.agent_key_env else None)
    return Proxy(gate, argv[i + 1:], server_name=a.server_name, pin=a.pin).run()


if __name__ == "__main__":
    sys.exit(main())
