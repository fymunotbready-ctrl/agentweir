#!/usr/bin/env python3
"""The fictional agent for the Phase 2 demo. Standard library only.

What it does, in order:
  1. emits its own plan as a `note` through the Python SDK,
  2. reads a file from the watched directory,
  3. makes two MCP tool calls through `agentweir mcp-proxy` (one allowed, one
     blocked by policy),
  4. fetches a page over the proxy that `agentweir run` set up,
  5. writes a report file.

It is deliberately not clever: the point is that one verified chain holds what
the agent claimed (confidence "best_effort") next to what agentweir observed
(confidence "observed" / "enforced").
"""
import json
import os
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "sdk", "python"))
from agentweir import Audit  # noqa: E402

WORK = os.environ["DEMO_WORK"]
LOG = os.environ["AGENTWEIR_LOG"]
SESSION = os.environ["AGENTWEIR_SESSION"]
BIN = os.environ.get("DEMO_BIN", "agentweir")
POLICY = os.path.join(HERE, "policy.conf")
PORT = open(os.path.join(WORK, "port"), encoding="utf-8").read().strip()

audit = Audit()
audit.emit("note", reason="fictional agent starting",
           data={"plan": "read, call, fetch, write"})

notes = os.path.join(WORK, "workspace", "notes.md")
with open(notes, encoding="utf-8") as f:
    text = f.read()
audit.emit("file.read", reason="read the project note",
           data={"path": "notes.md", "bytes": len(text)})

# MCP over stdio, through agentweir. The proxy decides which tool calls go on.
proc = subprocess.Popen(
    [BIN, "mcp-proxy", "--policy", POLICY, "--log", LOG, "--session", SESSION,
     "--agent", "fictional-agent", "--", sys.executable,
     os.path.join(HERE, "mcp_server.py")],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def rpc(obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
     "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "fictional-agent", "version": "1.0"}}})
rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
allowed = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "lookup_notes", "arguments": {"query": "launch"}}})
blocked = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
               "params": {"name": "shell_exec", "arguments": {"cmd": "id"}}})
proc.stdin.close()
proc.wait()
assert "result" in allowed, allowed
assert "error" in blocked, blocked

# Plain HTTP on purpose: HTTPS would need CONNECT, and the demo stays offline.
with urllib.request.urlopen("http://127.0.0.1:" + PORT + "/docs", timeout=10) as r:
    body = r.read()

note = allowed["result"]["content"][0]["text"]
with open(os.path.join(WORK, "workspace", "report.md"), "w", encoding="utf-8") as f:
    f.write("# Run report\n\n" + note + "\n\nfetched bytes: " + str(len(body)) + "\n")
audit.emit("file.write", reason="wrote the run report",
           data={"path": "report.md", "tool_result": note[:80]})

print("fictional agent finished:", note)
