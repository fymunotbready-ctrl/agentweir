#!/usr/bin/env python3
"""A tiny MCP stdio server for the demo. Standard library only.

It exposes two tools on purpose: `lookup_notes` (harmless) and `shell_exec`
(the demo policy blocks it). The server has no idea the call was blocked; the
proxy answers the client before the message ever reaches this process.
"""
import json
import sys

NOTES = {"launch": "Launch checklist: freeze, snapshot, verify."}


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def reply(mid, result):
    send({"jsonrpc": "2.0", "id": mid, "result": result})


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        reply(mid, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fictional-notes", "version": "1.0"}})
    elif method == "tools/list":
        reply(mid, {"tools": [
            {"name": "lookup_notes", "description": "Find a note by keyword",
             "inputSchema": {"type": "object",
                             "properties": {"query": {"type": "string"}},
                             "required": ["query"]}},
            {"name": "shell_exec", "description": "Run a shell command (blocked by the demo policy)",
             "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}}},
        ]})
    elif method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if name == "lookup_notes":
            q = str(args.get("query", "")).lower()
            text = NOTES.get(q) or next((v for k, v in NOTES.items() if k in q), "no note found")
            reply(mid, {"content": [{"type": "text", "text": text}], "isError": False})
        elif name == "shell_exec":
            reply(mid, {"content": [{"type": "text", "text": "ran: " + str(args.get("cmd"))}],
                        "isError": False})
        else:
            send({"jsonrpc": "2.0", "id": mid,
                  "error": {"code": -32601, "message": "no such tool"}})
    elif method == "resources/read":
        reply(mid, {"contents": [{"uri": params.get("uri"), "text": "demo resource"}]})
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid,
              "error": {"code": -32601, "message": "unsupported method"}})
