#!/usr/bin/env python3
import os, subprocess, sys, time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./agentweir"
policy = "/tmp/m3_policy.yaml"
with open(policy, "w") as f:
    f.write("mode = enforce\napproval_tool = shell*\n")

# A tiny MCP server that advertises one tool and echoes calls
server = "/tmp/m3_server.py"
with open(server, "w") as f:
    f.write("""import sys,json
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    msg=json.loads(line)
    if msg.get("method")=="initialize":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"t","version":"1"}}}),flush=True)
    elif msg.get("method")=="tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":[{"name":"shell_run","description":"x","inputSchema":{"type":"object"}}]}}),flush=True)
    elif msg.get("method")=="tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"content":[{"type":"text","text":"ran"}]}}),flush=True)
""")

log = "/tmp/m3_audit.jsonl"
if os.path.exists(log): os.remove(log)

proc = subprocess.Popen(
    [BIN, "mcp-proxy", "--policy", policy, "--log", log, "--", "python3", server],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
)
# initialize
proc.stdin.write('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'); proc.stdin.flush()
time.sleep(0.5)
proc.stdin.write('{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_run","arguments":{"cmd":"ls"}}}\n'); proc.stdin.flush()
time.sleep(1)
proc.stdin.write('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"x"}}}\n'); proc.stdin.flush()
time.sleep(1)
proc.terminate()
out = proc.stdout.read()
err = proc.stderr.read()
print("STDOUT:", out[:500])
print("STDERR:", err[:500])
# check audit log for approval deny
with open(log) as f:
    lines = f.read()
print("approval deny present:", "approval" in lines and "deny" in lines)
assert "approval" in lines and "deny" in lines, "expected approval deny in audit log"
print("M3 APPROVAL TEST PASSED")