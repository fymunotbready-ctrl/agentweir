#!/usr/bin/env python3
"""Phase 2 tests: MCP proxy, command/file capture, emit API and SDKs.

Usage: python3 tests/test_phase2.py ./agentweir-asan

Like the Phase 1 suite, the chain is re-verified independently in Python so a
bug in the C++ verifier cannot hide a broken log. Every check names what it
actually asserts; nothing here claims to prove the tool is safe, only that these
specific behaviours hold.
"""
import hashlib, json, os, re, shutil, socket, subprocess, sys, tempfile, threading

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="aw-p2-")
passed = failed = skipped = 0
ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name, detail)


def skip(name, why):
    global skipped
    skipped += 1
    print("SKIP", name, "-", why)


def run(*args, stdin=None, cwd=None):
    return subprocess.run([BIN, *args], capture_output=True, text=True, input=stdin,
                          env=ENV, cwd=cwd)


def policy(name, body):
    p = os.path.join(TMP, name)
    with open(p, "w") as f:
        f.write(body)
    return p


def lines(log):
    """Records of one log file, as dicts (rotation is not exercised here)."""
    if not os.path.exists(log):
        return []
    return [json.loads(l) for l in open(log).read().splitlines() if l.strip()]


def independent_verify(log):
    prev = seq = None
    for line in open(log).read().splitlines():
        rec = json.loads(line)
        h = rec.pop("hash")
        if prev is None:
            prev, seq = rec["prev"], rec["seq"] - 1
        if rec["prev"] != prev or rec["seq"] != seq + 1:
            return False, "link/seq mismatch at %s" % rec["seq"]
        body = json.dumps(rec, separators=(",", ":"), ensure_ascii=True).encode()
        if hashlib.sha256(body).hexdigest() != h:
            return False, "hash mismatch at %s" % rec["seq"]
        prev, seq = h, rec["seq"]
    return True, ""


DENY_NET = policy("deny.conf", "mode = enforce\nallow = nothing.invalid\nallow_ports = 443\n")
TOOL_POLICY = policy("tools.conf", "mode = enforce\ndeny_tool = shell_exec\ndeny_tool = danger_*\n")
MONITOR_TOOLS = policy("monitor.conf", "mode = monitor\ndeny_tool = shell_exec\n")

SERVER = os.path.join(TMP, "mcp_server.py")
with open(SERVER, "w") as f:
    f.write(r'''
import json, os, sys
recv_path = os.environ.get("MCP_RECEIVED")
recv = open(recv_path, "a") if recv_path else None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    if recv:
        recv.write(line + "\n")
        recv.flush()
    try:
        m = json.loads(line)
    except ValueError:
        continue
    mid = m.get("id")
    if mid is None:
        continue
    method = m.get("method")
    params = m.get("params") or {}
    if method == "tools/call":
        result = {"content": [{"type": "text", "text": "ok:" + str(params.get("name"))}]}
    elif method == "resources/read":
        result = {"contents": [{"uri": params.get("uri"), "text": "data"}]}
    else:
        result = {"method": method}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
    sys.stdout.flush()
''')


def mcp(log, lines_in, policy_path=None, extra=(), received=None, timeout=60):
    env = dict(ENV)
    if received:
        env["MCP_RECEIVED"] = received
    argv = [BIN, "mcp-proxy", "--log", log, *extra]
    if policy_path:
        argv += ["--policy", policy_path]
    argv += ["--", sys.executable, SERVER]
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, env=env)
    out, err = p.communicate("\n".join(lines_in) + "\n", timeout=timeout)
    replies = [json.loads(x) for x in out.splitlines() if x.strip()]
    return p.returncode, replies, err


def rpc(mid, method, params):
    return json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})


# ---------------------------------------------------------------------------
# 1. MCP proxy: relay, observe, enforce
log = os.path.join(TMP, "mcp.jsonl")
recv = os.path.join(TMP, "received1.log")
rc, replies, err = mcp(log, [
    rpc(1, "initialize", {"protocolVersion": "2024-11-05"}),
    rpc(2, "tools/call", {"name": "echo", "arguments": {"text": "hi"}}),
    rpc(3, "resources/read", {"uri": "file:///demo/notes.md"}),
], policy_path=TOOL_POLICY, extra=("--session", "sess_test", "--agent", "test-agent"),
    received=recv)
recs = lines(log)
calls = [r for r in recs if r["type"] == "tool.call"]
reads = [r for r in recs if r["type"] == "resource.read"]
check("mcp-proxy relays the server's replies", len(replies) == 3 and replies[1]["result"]["content"][0]["text"] == "ok:echo",
      str(replies))
check("mcp-proxy returns the server's exit code", rc == 0, str(rc))
check("an allowed tool call is logged as enforced allow",
      len(calls) == 1 and calls[0]["decision"] == "allow" and calls[0]["confidence"] == "enforced",
      str(calls))
check("the tool-call record names the tool and hashes its arguments",
      calls and calls[0]["data"]["tool"] == "echo" and
      calls[0]["data"]["args_sha256"] == hashlib.sha256(
          json.dumps({"text": "hi"}, separators=(",", ":")).encode()).hexdigest()
      and calls[0]["data"]["args_bytes"] > 0, json.dumps(calls[0]["data"]) if calls else "")
check("resource reads are recorded with their URI",
      len(reads) == 1 and reads[0]["data"]["uri"] == "file:///demo/notes.md", str(reads))
check("session and agent flags reach MCP records",
      all(r["session"] == "sess_test" and r["agent"] == "test-agent" for r in recs), str(recs[:1]))
check("mcp.start and mcp.exit bracket the session",
      recs[0]["type"] == "mcp.start" and recs[-1]["type"] == "mcp.exit", [r["type"] for r in recs])
check("the MCP session log verifies", run("verify", log).returncode == 0)
check("independent Python re-verification agrees", independent_verify(log)[0], independent_verify(log)[1])

# 1b. prompts: the sampling text and the prompt template request are recorded
KEY = "sk-proj-" + "Z9y8X7w6V5u4T3s2R1q0" * 2
SAMPLING = os.path.join(TMP, "mcp_sampling.py")
with open(SAMPLING, "w") as f:
    f.write('''
import json, sys
key = "KEY"
msg = {"jsonrpc": "2.0", "id": 900, "method": "sampling/createMessage",
       "params": {"model": "demo-model", "messages": [
           {"role": "user", "content": {"type": "text", "text": "Summarise ticket 42. Key: " + key}}]}}
sys.stdout.write(json.dumps(msg) + "\\n")
sys.stdout.flush()
for line in sys.stdin:
    pass
'''.replace("KEY", KEY))

log = os.path.join(TMP, "mcp_prompt.jsonl")
p = subprocess.Popen([BIN, "mcp-proxy", "--log", log, "--policy", TOOL_POLICY, "--",
                      sys.executable, SAMPLING], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE, text=True, env=ENV)
out, err = p.communicate("\n".join([
    rpc(30, "prompts/get", {"name": "ticket-summary", "arguments": {"id": "42"}}),
    rpc(31, "initialize", {"protocolVersion": "2024-11-05"}),
]) + "\n", timeout=60)
recs = lines(log)
samples = [r for r in recs if r["type"] == "prompt.text"]
requests = [r for r in recs if r["type"] == "prompt.request"]
served_out = [json.loads(x) for x in out.splitlines() if x.strip()]
want = "Summarise ticket 42. Key: " + KEY
check("a sampling request is recorded as prompt.text", len(samples) == 1, str(recs))
check("the sampling record hashes the exact prompt text",
      samples and samples[0]["data"]["text_sha256"] == hashlib.sha256(want.encode()).hexdigest() and
      samples[0]["data"]["text_bytes"] == len(want), json.dumps(samples[0]["data"]) if samples else "")
check("the sampling record names the model and counts the messages",
      samples and samples[0]["data"]["model"] == "demo-model" and samples[0]["data"]["messages"] == 1,
      json.dumps(samples[0]["data"]) if samples else "")
check("a secret inside a sampling prompt is redacted before it is stored",
      samples and KEY not in json.dumps(samples[0]) and "[REDACTED:" in samples[0]["data"]["text"],
      json.dumps(samples[0]) if samples else "")
check("the sampling request still reaches the client",
      any(m.get("method") == "sampling/createMessage" for m in served_out), out[:300])
check("a prompts/get request is recorded with its argument hash",
      len(requests) == 1 and requests[0]["data"]["prompt"] == "ticket-summary" and
      requests[0]["data"]["args_sha256"] == hashlib.sha256(
          json.dumps({"id": "42"}, separators=(",", ":")).encode()).hexdigest(), str(requests))
check("the prompt-bearing log verifies", run("verify", log).returncode == 0)

# 2. deny_tool: asked-for tool never reaches the server
log = os.path.join(TMP, "mcp_deny.jsonl")
recv = os.path.join(TMP, "received2.log")
rc, replies, err = mcp(log, [
    rpc(10, "tools/call", {"name": "shell_exec", "arguments": {"cmd": "id"}}),
], policy_path=TOOL_POLICY, received=recv)
recs = lines(log)
call = next((r for r in recs if r["type"] == "tool.call"), None)
served = open(recv).read() if os.path.exists(recv) else ""
check("a denied tool call gets a JSON-RPC error with the same id",
      len(replies) == 1 and replies[0]["id"] == 10 and "error" in replies[0], str(replies))
check("a denied tool call never reaches the MCP server", "shell_exec" not in served, served)
check("the denial is logged as enforced deny",
      call is not None and call["decision"] == "deny" and call["confidence"] == "enforced" and
      call["rule"] == "deny_tool", str(call))
check("the denial is visible to the user", "BLOCKED MCP tool shell_exec" in err, err[-300:])

rc, replies, err = mcp(os.path.join(TMP, "mcp_wild.jsonl"), [
    rpc(11, "tools/call", {"name": "danger_rm_rf", "arguments": {}}),
], policy_path=TOOL_POLICY, received=os.path.join(TMP, "received3.log"))
check("a wildcard deny_tool rule matches a prefix", "error" in replies[0], str(replies))

# 3. monitor mode: report, never interfere
log = os.path.join(TMP, "mcp_monitor.jsonl")
recv = os.path.join(TMP, "received4.log")
rc, replies, err = mcp(log, [
    rpc(12, "tools/call", {"name": "shell_exec", "arguments": {"cmd": "id"}}),
], policy_path=MONITOR_TOOLS, received=recv)
call = next((r for r in lines(log) if r["type"] == "tool.call"), None)
check("monitor mode forwards the denied call", "result" in replies[0], str(replies))
check("monitor mode logs monitor_would_deny", call and call["decision"] == "monitor_would_deny", str(call))

# 4. hostile client input
log = os.path.join(TMP, "mcp_bad.jsonl")
recv = os.path.join(TMP, "received5.log")
rc, replies, err = mcp(log, ['{"jsonrpc": "2.0", "id": 1, "method": ', rpc(2, "tools/list", {})],
                       policy_path=TOOL_POLICY, received=recv)
served = open(recv).read() if os.path.exists(recv) else ""
bad = [r for r in lines(log) if r["type"] == "mcp.message"]
check("an unparseable client message is logged as an error",
      len(bad) == 1 and bad[0]["decision"] == "error", str(bad))
served_lines = [l for l in served.splitlines() if l.strip()]
check("enforce mode drops an unparseable message",
      len(served_lines) == 1 and '"id": 2' in served_lines[0], served[:300])
check("a valid message after a bad one is still relayed", "tools/list" in served, served[:200])
check("the log verifies after malformed input", run("verify", log).returncode == 0)

log = os.path.join(TMP, "mcp_bad_monitor.jsonl")
recv = os.path.join(TMP, "received6.log")
mcp(log, ['{"jsonrpc": "2.0", "id": 1, "method": '], policy_path=MONITOR_TOOLS, received=recv)
served = open(recv).read() if os.path.exists(recv) else ""
check("monitor mode forwards an unparseable message unchanged",
      '"method":' in served and 'tools/call' not in served, served[:200])

log = os.path.join(TMP, "mcp_big.jsonl")
big = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                  "params": {"name": "big", "arguments": {"blob": "a" * (9 << 20)}}})
recv = os.path.join(TMP, "received7.log")
rc, replies, err = mcp(log, [big], policy_path=TOOL_POLICY, received=recv, timeout=120)
recs = lines(log)
over = [r for r in recs if r["type"] == "mcp.message" and "exceeded" in r["reason"]]
check("an oversized MCP message is dropped and logged", len(over) == 1, str([r["reason"] for r in recs]))
check("an oversized MCP message never reaches the server",
      not (os.path.exists(recv) and open(recv).read()), "")
check("the log stays small after an oversized message", os.path.getsize(log) < (1 << 20),
      str(os.path.getsize(log)))
check("the log verifies after an oversized message", run("verify", log).returncode == 0)

# 5. secrets in tool arguments never reach disk
log = os.path.join(TMP, "mcp_secret.jsonl")
secret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0" * 2
rc, replies, err = mcp(log, [rpc(20, "tools/call", {"name": "store",
                                                   "arguments": {"api_key": secret}})],
                       policy_path=TOOL_POLICY)
raw = open(log).read()
check("a secret in tool arguments is not stored", secret not in raw, raw[:300])
check("the argument preview is still there, redacted",
      '"args":' in raw and "[REDACTED:" in raw, raw[:400])
check("the secret-bearing log still verifies", run("verify", log).returncode == 0)

# 6. non-UTF-8 tool name is refused, not passed on
log = os.path.join(TMP, "mcp_utf8.jsonl")
recv = os.path.join(TMP, "received8.log")
raw_line = b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"bad\xffname"}}\n'
env = dict(ENV, MCP_RECEIVED=recv)
p = subprocess.Popen([BIN, "mcp-proxy", "--log", log, "--policy", TOOL_POLICY, "--",
                      sys.executable, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE, env=env)
p.communicate(raw_line, timeout=30)
served = open(recv).read() if os.path.exists(recv) else ""
check("an invalid-UTF-8 tool name is logged as an error",
      any(r["type"] == "tool.call" and r["decision"] == "error" for r in lines(log)), str(lines(log)))
check("enforce mode does not pass an invalid-UTF-8 tool name on", "bad" not in served, served)

# ---------------------------------------------------------------------------
# 7. run: command capture, exit code, file capture
WD = os.path.join(TMP, "watched")
os.makedirs(os.path.join(WD, "sub"), exist_ok=True)
open(os.path.join(WD, "a.txt"), "w").write("before\n")
open(os.path.join(WD, "gone.txt"), "w").write("delete me\n")
with open(os.path.join(WD, "big.bin"), "wb") as f:
    f.write(b"0" * (9 << 20))  # above the 8 MiB hashing cap
WEIRD = 'we"ird\nname.txt'

CHILD = (
    "import os\n"
    "d = os.environ['WD']\n"
    "open(os.path.join(d, 'a.txt'), 'w').write('after\\n')\n"
    "os.remove(os.path.join(d, 'gone.txt'))\n"
    "os.symlink('/etc/passwd', os.path.join(d, 'escape'))\n"
    "open(os.path.join(d, " + repr(WEIRD) + "), 'w').write('x')\n"
    "open(os.path.join(d, 'sub', 'new.txt'), 'w').write('n')\n"
    "with open(os.path.join(d, 'huge.bin'), 'wb') as f:\n"
    "    f.write(b'0' * (9 << 20))\n"
)

log = os.path.join(TMP, "run.jsonl")
res = subprocess.run([BIN, "run", "--policy", DENY_NET, "--log", log, "--watch", WD,
                      "--agent", "watcher", "--", sys.executable, "-c", CHILD],
                     capture_output=True, text=True, env=dict(ENV, WD=WD))
recs = lines(log)
execs = [r for r in recs if r["type"] == "proc.exec"]
exits = [r for r in recs if r["type"] == "proc.exit"]
writes = {r["data"]["path"]: r for r in recs if r["type"] == "file.write"}
deletes = {r["data"]["path"]: r for r in recs if r["type"] == "file.delete"}

check("run returns the command's exit code", res.returncode == 0, str(res.returncode) + res.stderr[-300:])
check("proc.exec records the argv it started",
      len(execs) == 1 and execs[0]["data"]["argv"][0] == sys.executable and
      execs[0]["data"]["argc"] == 3, str(execs))
check("proc.exit records the exit code and duration",
      len(exits) == 1 and exits[0]["data"]["code"] == 0 and "duration_ms" in exits[0]["data"],
      str(exits))
check("proc records carry the observed confidence",
      execs and execs[0]["confidence"] == "observed" and execs[0]["agent"] == "watcher")
check("an edited file is captured as modified",
      "a.txt" in writes and writes["a.txt"]["data"]["change"] == "modified", str(list(writes)))
check("a created nested file is captured", "sub/new.txt" in writes, str(list(writes)))
check("a deleted file is captured", "gone.txt" in deletes, str(list(deletes)))
check("a created file has a sha256 of its contents",
      writes.get(WEIRD, {}).get("data", {}).get("sha256") ==
      hashlib.sha256(b"x").hexdigest(), str(writes.get(WEIRD)))
check("a filename with a quote and a newline is escaped, not split into two records",
      WEIRD in writes and all("\\n" not in k for k in writes), str(list(writes)))
check("a symlink is recorded but not followed",
      "escape" in writes and writes["escape"]["data"]["link"] is True and
      writes["escape"]["data"]["sha256"] is None, str(writes.get("escape")))
check("a file above the hashing cap is recorded by size only",
      "huge.bin" in writes and writes["huge.bin"]["data"]["large"] is True and
      writes["huge.bin"]["data"]["sha256"] is None, str(writes.get("huge.bin")))
check("the pre-existing big file is not re-hashed", "big.bin" not in writes)
check("no absolute path leaks into file records",
      all(not p.startswith("/") and ".." not in p.split("/") for p in writes), str(list(writes)))
check("the run log verifies", run("verify", log).returncode == 0)
check("independent Python re-verification agrees", independent_verify(log)[0], independent_verify(log)[1])

log = os.path.join(TMP, "run_exit.jsonl")
res = run("run", "--policy", DENY_NET, "--log", log, "--", "sh", "-c", "exit 5")
exits = [r for r in lines(log) if r["type"] == "proc.exit"]
check("a non-zero exit is still returned to the caller", res.returncode == 5, str(res.returncode))
check("a non-zero exit is labelled exit_nonzero",
      exits and exits[0]["decision"] == "exit_nonzero" and exits[0]["data"]["code"] == 5, str(exits))

res = run("run", "--policy", DENY_NET, "--log", os.path.join(TMP, "w.jsonl"),
          "--watch", os.path.join(TMP, "nope"), "--", "true")
check("--watch refuses a directory that does not exist", res.returncode == 2 and "existing directory" in res.stderr,
      res.stderr)

# ---------------------------------------------------------------------------
# 8. emit API
log = os.path.join(TMP, "emit.jsonl")


def emit(payload, extra=()):
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return run("emit", "--log", log, "--session", "sess_emit", "--agent", "agent_x", *extra,
               stdin=text)


def emit_ok(name, payload):
    r = emit(payload)
    ok = r.returncode == 0
    check(name, ok, r.stderr)
    return r


r = emit_ok("emit writes a well-formed event",
            {"type": "tool.call", "decision": "allow", "reason": "did a thing",
             "data": {"tool": "search", "hits": 3, "cached": False, "note": "ok"}})
check("emit prints the position it wrote", r.returncode == 0 and json.loads(r.stdout)["seq"] == 1, r.stdout)
rec = lines(log)[0]
check("an emitted event is layer=emit and confidence=best_effort",
      rec["layer"] == "emit" and rec["confidence"] == "best_effort", str(rec))
check("an emitted event carries the CLI session and agent",
      rec["session"] == "sess_emit" and rec["agent"] == "agent_x", str(rec))
check("emitted data keeps its types", rec["data"] == {"tool": "search", "hits": 3,
                                                      "cached": False, "note": "ok"},
      json.dumps(rec["data"]))

emit_ok("emit accepts a note", {"type": "note", "reason": "thinking"})

r = emit({"type": "net.connect", "decision": "allow", "data": {"host": "evil.test"}})
check("emit refuses a network event type", r.returncode == 2 and "not an emittable" in r.stderr, r.stderr)
r = emit({"type": "tool.call", "confidence": "enforced"})
check("emit refuses a payload that sets confidence", r.returncode == 2 and "may not set" in r.stderr, r.stderr)
r = emit({"type": "tool.call", "seq": 99})
check("emit refuses a payload that sets the sequence number", r.returncode == 2, r.stderr)
r = emit({"type": "tool.call", "data": {"nested": {"a": 1}}})
check("emit refuses nested data", r.returncode == 2 and "must be a string, number or boolean" in r.stderr,
      r.stderr)
r = emit({"type": "tool.call", "data": {"list": [1, 2]}})
check("emit refuses array data", r.returncode == 2, r.stderr)
r = emit({"type": "tool.call", "reason": "x" * 3000})
check("emit refuses an oversized reason", r.returncode == 2 and "2000" in r.stderr, r.stderr)
r = emit({"type": "tool.call", "data": {"big": "x" * 5000}})
check("emit refuses oversized data", r.returncode == 2, r.stderr)
r = emit({"type": "tool.call", "extra": 1})
check("emit refuses an unknown field", r.returncode == 2 and "unknown field" in r.stderr, r.stderr)
r = emit("not json")
check("emit refuses a non-JSON payload", r.returncode == 2 and "invalid JSON" in r.stderr, r.stderr)
r = emit({"type": "tool.call", "reason": "together\nwith a newline"})
check("emit still accepts text with a newline", r.returncode == 0, r.stderr)

count_before = len(lines(log))
r = emit({"type": "tool.call", "rule": "not a rule!"})
check("emit refuses a malformed rule id", r.returncode == 2, r.stderr)
check("a refused payload adds no record", len(lines(log)) == count_before)
check("the emit log verifies", run("verify", log).returncode == 0)
check("independent Python re-verification agrees on emitted records",
      independent_verify(log)[0], independent_verify(log)[1])

# concurrent emitters share one chain
clog = os.path.join(TMP, "emit_concurrent.jsonl")
results = []
lock = threading.Lock()


def worker(i):
    r = run("emit", "--log", clog, "--agent", "conc-%d" % i,
            stdin=json.dumps({"type": "note", "reason": "worker %d" % i}))
    with lock:
        results.append((i, r.returncode, r.stderr))

threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
for t in threads:
    t.start()
for t in threads:
    t.join()
recs = lines(clog)
check("20 concurrent emitters all succeed", all(rc == 0 for _, rc, _ in results),
      str([x for x in results if x[1] != 0]))
check("20 concurrent emitters produce 20 records", len(recs) == 20, str(len(recs)))
check("concurrent appends keep sequence numbers contiguous",
      [r["seq"] for r in recs] == list(range(1, 21)), str([r["seq"] for r in recs]))
check("the concurrent chain verifies", run("verify", clog).returncode == 0)
check("independent Python re-verification agrees under concurrency",
      independent_verify(clog)[0], independent_verify(clog)[1])

# emit refuses a tampered log rather than extending it
tlog = os.path.join(TMP, "emit_tampered.jsonl")
run("emit", "--log", tlog, stdin=json.dumps({"type": "note"}))
data = open(tlog).read().replace('"decision":"observed"', '"decision":"allow"')
open(tlog, "w").write(data)
r = run("emit", "--log", tlog, stdin=json.dumps({"type": "note"}))
check("emit refuses to append to a tampered log", r.returncode == 2 and "verification" in r.stderr, r.stderr)

# ---------------------------------------------------------------------------
# 9. SDKs
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))
try:
    import agentweir as py_sdk
    slog = os.path.join(TMP, "sdk_py.jsonl")
    audit = py_sdk.Audit(log=slog, session="sess_sdk", agent="py-agent", binary=BIN)
    pos = audit.emit("tool.call", decision="allow", reason="via the SDK", data={"tool": "x"})
    rec = lines(slog)[0]
    check("the Python SDK appends a verified record",
          pos["seq"] == 1 and len(pos["hash"]) == 64 and rec["agent"] == "py-agent", str(pos))
    check("the Python SDK event verifies", run("verify", slog).returncode == 0)
    try:
        audit.emit("net.connect", data={"host": "x"})
        raised = False
    except py_sdk.EmitError as e:
        raised = "not an emittable" in str(e)
    check("the Python SDK refuses a network event type locally", raised)
except Exception as e:  # pragma: no cover - reported, never hidden
    check("the Python SDK loads", False, repr(e))

node = shutil.which("node")
if node:
    nlog = os.path.join(TMP, "sdk_node.jsonl")
    script = (
        "const { Audit } = require(%r);"
        "const a = new Audit({ log: %r, session: 'sess_node', agent: 'node-agent', binary: %r });"
        "const r = a.emit('tool.call', { decision: 'allow', reason: 'via node', data: { tool: 'y' } });"
        "process.stdout.write(JSON.stringify(r));"
    ) % (os.path.join(ROOT, "sdk", "node", "agentweir.js"), nlog, BIN)
    r = subprocess.run([node, "-e", script], capture_output=True, text=True, env=ENV)
    check("the Node SDK appends and prints a position",
          r.returncode == 0 and json.loads(r.stdout)["seq"] == 1, r.stdout + r.stderr)
    if r.returncode == 0:
        rec = lines(nlog)[0]
        check("the Node SDK record carries its session and agent",
              rec["session"] == "sess_node" and rec["agent"] == "node-agent", str(rec))
        check("the Node SDK event verifies", run("verify", nlog).returncode == 0)
else:
    skip("the Node SDK appends and prints a position", "node is not installed here")

# ---------------------------------------------------------------------------
# 10. the end-to-end fictional-agent demo
def port_busy(port):
    s = socket.socket()
    # Match the demo server: HTTPServer sets allow_reuse_address, so TIME_WAIT
    # from an earlier run must not look like a busy port.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


if port_busy(18080):
    skip("the end-to-end demo produces one verified chain", "port 18080 is already in use")
else:
    r = subprocess.run(["sh", os.path.join(ROOT, "examples", "fictional-agent", "run_demo.sh"), BIN],
                       capture_output=True, text=True, env=ENV, timeout=180)
    out = r.stdout + r.stderr
    check("the demo runs to completion", r.returncode == 0, out[-800:])
    check("the demo's chain verifies at the end", "OK:" in out and "chain valid" in out, out[-400:])
    m = re.search(r"^Log: (.+)$", r.stdout, re.M)
    demo_log = m.group(1) if m else ""
    drecs = lines(demo_log) if demo_log else []
    kinds = {x["type"] for x in drecs}
    check("the demo log is one chain written by three processes",
          bool(demo_log) and run("verify", demo_log).returncode == 0 and
          [x["seq"] for x in drecs] == list(range(1, len(drecs) + 1)),
          str([x["seq"] for x in drecs]))
    check("the demo records the network call, the tool calls and the file write",
          {"net.connect", "tool.call", "file.write", "proc.exec", "proc.exit", "note"} <= kinds,
          str(sorted(kinds)))
    decisions = {(x["data"].get("tool"), x["decision"]) for x in drecs if x["type"] == "tool.call"}
    check("the demo shows one allowed and one blocked tool call",
          ("lookup_notes", "allow") in decisions and ("shell_exec", "deny") in decisions,
          str(decisions))
    check("the demo records the agent's own claims as best_effort",
          any(x["confidence"] == "best_effort" for x in drecs), "")

print("\n%d passed, %d failed, %d skipped" % (passed, failed, skipped))
sys.exit(1 if failed else 0)
