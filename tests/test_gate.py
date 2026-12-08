#!/usr/bin/env python3
"""Tests for `agentweir gate`: the audit log as a CI merge blocker.

Usage: python3 tests/test_gate.py ./agentweir-asan

Most logs here are written directly in Python, one JSON record per line, hashed
the way the C++ writer hashes them (SHA-256 over the record body without its
"hash" field). That lets a test give a record any verdict, confidence or
payload, and it also means the gate is exercised against a chain the binary did
not write. Two checks use the real proxy and the real `emit` path so the gate is
not only tested on synthetic input.
"""
import hashlib, json, os, signal, socket, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
TMP = tempfile.mkdtemp(prefix="aw-gate-")
ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
GENESIS = "0" * 64
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name, detail)


def run(*args, stdin=None, timeout=120):
    return subprocess.run([BIN, *args], capture_output=True, text=True, input=stdin,
                          env=ENV, timeout=timeout)


def policy(name, body):
    path = os.path.join(TMP, name)
    with open(path, "w") as f:
        f.write(body)
    return path


def record(seq, prev, type_, layer, confidence="enforced", decision="allow", reason="",
           host="", port=0, method="", data=None):
    fields = ['"v":2', '"seq":%d' % seq, '"id":"evt_%d"' % seq,
              '"ts":"2026-12-08T10:00:%02dZ"' % (seq % 60),
              '"session":"ci"', '"agent":"fake"',
              '"type":"%s"' % type_, '"layer":"%s"' % layer,
              '"confidence":"%s"' % confidence, '"decision":"%s"' % decision,
              '"reason":"%s"' % reason]
    if host:
        fields += ['"conn":1', '"host":"%s"' % host, '"port":%d' % port,
                   '"method":"%s"' % method]
    if data is not None:
        fields.append('"data":%s' % json.dumps(data, separators=(",", ":")))
    body = "{" + ",".join(fields) + ',"prev":"' + prev + '"}'
    h = hashlib.sha256(body.encode()).hexdigest()
    return body[:-1] + ',"hash":"' + h + '"}'


def write_log(name, specs):
    prev, out = GENESIS, []
    for i, (type_, layer, kw) in enumerate(specs, 1):
        line = record(i, prev, type_, layer, **kw)
        out.append(line)
        prev = json.loads(line)["hash"]
    path = os.path.join(TMP, name)
    with open(path, "w") as f:
        f.write("\n".join(out) + ("\n" if out else ""))
    return path


def connect(host, port=443, method="CONNECT", decision="allow", confidence="enforced", reason=""):
    return ("net.connect", "net", dict(host=host, port=port, method=method, decision=decision,
                                       confidence=confidence, reason=reason))


def tool(name, decision="allow", confidence="enforced"):
    return ("tool.call", "mcp", dict(decision=decision, confidence=confidence, reason="",
                                     data={"tool": name}))


def write_file(large=False, path="/workspace/out.bin"):
    return ("file.write", "file", dict(decision="allow", confidence="observed", reason="",
                                       data={"path": path, "large": large}))


POL = policy("good.conf", "mode = enforce\nallow = api.example.com\nallow = *.example.net\n"
                          "allow_ports = 443\nallow_ports = 80\n")
POL_TOOL = policy("tools.conf", "allow = api.example.com\nallow_ports = 443\ndeny_tool = shell_exec\n")
POL_METHOD = policy("methods.conf", "allow = api.example.com\nallow_ports = 80\ndeny_method = TRACE\n")
POL_EMPTY = policy("empty.conf", "allow = nothing.invalid\nallow_ports = 443\n")

print("== exit 0: a log that verifies and matches the policy")
good = write_log("good.jsonl", [connect("api.example.com"), connect("cdn.example.net"),
                                connect("api.example.com", port=80, method="GET"),
                                tool("search"), write_file()])
r = run("gate", good, "--policy", POL)
check("a matching log exits 0", r.returncode == 0, r.stdout + r.stderr)
check("the pass names the record count", "5 record(s)" in r.stdout, r.stdout)
check("the pass names connections and tool calls",
      "3 connection(s), 1 tool call(s)" in r.stdout, r.stdout)
check("the pass says the chain verified", "the chain verified" in r.stdout, r.stdout)
check("a matching log is not a bare silence", "PASS" in r.stdout, r.stdout)
check("the hand-built chain is accepted by agentweir verify itself",
      run("verify", good).returncode == 0)

r = run("gate", "--policy", POL, good)
check("the log path and --policy can be given in either order", r.returncode == 0, r.stdout + r.stderr)

print("== exit 1: unexpected host")
evil = write_log("evil.jsonl", [connect("api.example.com"),
                                connect("evil.example", decision="deny",
                                        reason="host not in allowlist")])
r = run("gate", evil, "--policy", POL)
check("an unexpected host exits 1", r.returncode == 1, r.stdout + r.stderr)
check("the finding names the host and port", "evil.example:443" in r.stdout, r.stdout)
check("the finding names the record's sequence number", "seq 2" in r.stdout, r.stdout)
check("the finding gives the policy reason", "host not in allowlist" in r.stdout, r.stdout)
check("the failure is not confused with a chain failure",
      "chain verified" in r.stdout and "did not pass verification" not in r.stdout, r.stdout)
check("one finding is counted as one", "1 finding(s)" in r.stdout, r.stdout)

wild = write_log("wild.jsonl", [connect("deep.cdn.example.net")])
check("a wildcard allow covers a matching subdomain", run("gate", wild, "--policy", POL).returncode == 0)

port = write_log("port.jsonl", [connect("api.example.com", port=8443)])
r = run("gate", port, "--policy", POL)
check("a disallowed port exits 1", r.returncode == 1, r.stdout)
check("the disallowed port is named", "8443" in r.stdout and "not allowed" in r.stdout, r.stdout)

print("== exit 1: a recorded block, even when the policy would allow it now")
mon = write_log("monitor.jsonl", [connect("api.example.com", decision="monitor_would_deny",
                                          confidence="observed")])
r = run("gate", mon, "--policy", POL)
check("a monitor-mode would-deny is a finding", r.returncode == 1, r.stdout)
check("the finding says what the proxy recorded", "monitor_would_deny" in r.stdout, r.stdout)

print("== exit 1: denied tools, large writes, best-effort records")
t = write_log("tool.jsonl", [tool("shell_exec")])
r = run("gate", t, "--policy", POL_TOOL)
check("a tool the policy denies exits 1", r.returncode == 1, r.stdout)
check("the denied tool is named", "shell_exec" in r.stdout, r.stdout)
check("the finding says the policy denies it", "denied by the policy" in r.stdout, r.stdout)
check("an allowed tool under the same policy passes",
      run("gate", write_log("tool-ok.jsonl", [tool("search")]), "--policy", POL_TOOL).returncode == 0)

m = write_log("method.jsonl", [connect("api.example.com", port=80, method="TRACE")])
r = run("gate", m, "--policy", POL_METHOD)
check("a denied plain-HTTP method exits 1", r.returncode == 1, r.stdout)
check("the denied method is named", "TRACE" in r.stdout, r.stdout)

big = write_log("large.jsonl", [write_file(large=True)])
r = run("gate", big, "--policy", POL)
check("a large write exits 1", r.returncode == 1, r.stdout)
check("the large write is named", "large" in r.stdout, r.stdout)
check("a normal write under the same policy passes",
      run("gate", write_log("small.jsonl", [write_file()]), "--policy", POL).returncode == 0)

be = write_log("best.jsonl", [("note", "emit", dict(confidence="best_effort",
                                                    decision="observed", reason="",
                                                    data={"text": "trust me"}))])
r = run("gate", be, "--policy", POL)
check("a best_effort record exits 1", r.returncode == 1, r.stdout)
check("the best_effort record is explained", "best_effort" in r.stdout and
      "not observed" in r.stdout, r.stdout)

e = run("emit", "--log", os.path.join(TMP, "emitted.jsonl"), stdin='{"type":"note","data":{"text":"hi"}}')
r = run("gate", os.path.join(TMP, "emitted.jsonl"), "--policy", POL)
check("a real emitted record is best_effort and fails the gate",
      e.returncode == 0 and r.returncode == 1, e.stderr + r.stdout)

print("== multiple findings are all listed")
both = write_log("both.jsonl", [connect("evil.example"), write_file(large=True)])
r = run("gate", both, "--policy", POL)
check("two findings are counted", "2 finding(s)" in r.stdout, r.stdout)
check("both findings are printed", "evil.example" in r.stdout and "large file write" in r.stdout,
      r.stdout)
check("the findings are numbered", "1. seq" in r.stdout and "2. seq" in r.stdout, r.stdout)

print("== exit 3: a tampered log")
tampered = os.path.join(TMP, "tampered.jsonl")
data = open(good).read().replace("api.example.com", "api.examples.com")
open(tampered, "w").write(data)
r = run("gate", tampered, "--policy", POL)
check("a tampered log exits 3", r.returncode == 3, r.stdout + r.stderr)
check("a tampered log is not reported as a policy finding",
      "did not pass verification" in r.stderr and "exit 3" in r.stderr, r.stderr)
check("a tampered log gives no PASS", "PASS" not in r.stdout, r.stdout)

trunc = os.path.join(TMP, "trunc.jsonl")
open(trunc, "w").write("\n".join(open(good).read().splitlines()[:-1]) + "\n")
check("a truncated tail is not caught without a checkpoint (documented limit)",
      run("gate", trunc, "--policy", POL).returncode in (0, 1))

print("== exit 2: unreadable input and usage")
r = run("gate", os.path.join(TMP, "missing.jsonl"), "--policy", POL)
check("a missing log exits 2", r.returncode == 2, r.stdout + r.stderr)
check("a missing log says it cannot be read", "cannot read log" in r.stderr, r.stderr)

r = run("gate", good)
check("a missing --policy is a usage error", r.returncode == 2 and "usage" in r.stderr, r.stderr)
r = run("gate", good, "--policy", os.path.join(TMP, "nope.conf"))
check("a missing policy file exits 2", r.returncode == 2, r.stderr)
check("a missing policy says why", "cannot use policy" in r.stderr, r.stderr)
r = run("gate", good, "--policy", policy("bad.conf", "secure = yes\n"))
check("an unknown policy key exits 2", r.returncode == 2 and "unknown key" in r.stderr, r.stderr)
r = run("gate", good, "--policy", POL, "--verbose")
check("an unknown option exits 2", r.returncode == 2 and "unknown option" in r.stderr, r.stderr)

print("== empty log and untouched input")
empty = os.path.join(TMP, "empty.jsonl")
open(empty, "w").close()
r = run("gate", empty, "--policy", POL)
check("an empty log passes the chain check", r.returncode == 0, r.stdout + r.stderr)
check("an empty log says there was nothing to check", "no records" in r.stdout, r.stdout)

before = hashlib.sha256(open(good, "rb").read()).hexdigest()
run("gate", good, "--policy", POL)
check("the gate does not modify the log", hashlib.sha256(open(good, "rb").read()).hexdigest() == before)

print("== job summary (markdown)")
sum_pass = os.path.join(TMP, "sum-pass.md")
r = run("gate", good, "--policy", POL, "--summary", sum_pass)
text = open(sum_pass).read() if os.path.exists(sum_pass) else ""
check("a passing run writes a summary", r.returncode == 0 and os.path.exists(sum_pass), r.stderr)
check("the passing summary says PASS", "### agentweir gate: PASS" in text, text)
check("the passing summary names the log and the policy", good in text and POL in text, text)

sum_fail = os.path.join(TMP, "sum-fail.md")
r = run("gate", both, "--policy", POL, "--summary", sum_fail)
text = open(sum_fail).read() if os.path.exists(sum_fail) else ""
check("a failing run writes a summary", r.returncode == 1 and os.path.exists(sum_fail), r.stderr)
check("the failing summary says FAIL", "### agentweir gate: FAIL" in text, text)
check("the failing summary has a findings table", "| seq | time | record | finding |" in text, text)
check("the table contains the offending host", "evil.example" in text, text)
check("the summary records that the chain verified", "Log chain: verified" in text, text)

with open(sum_fail, "a") as f:
    f.write("PREVIOUS SECTION\n")
run("gate", good, "--policy", POL, "--summary", sum_fail)
text = open(sum_fail).read()
check("the summary is appended, not overwritten", "PREVIOUS SECTION" in text and
      "agentweir gate: PASS" in text, text)

sum_chain = os.path.join(TMP, "sum-chain.md")
run("gate", tampered, "--policy", POL, "--summary", sum_chain)
text = open(sum_chain).read() if os.path.exists(sum_chain) else ""
check("a chain failure writes its own summary heading",
      "did not verify" in text and "no" in text.lower(), text)
check("the chain-failure summary does not claim a policy verdict",
      "POLICY FINDING" not in text and "finding(s)" not in text, text)

print("== exit codes are distinct")
codes = set()
for log, pol in [(good, POL), (evil, POL), (tampered, POL), (os.path.join(TMP, "missing.jsonl"), POL)]:
    codes.add(run("gate", log, "--policy", pol).returncode)
check("the four outcomes use four different exit codes", codes == {0, 1, 2, 3}, str(codes))

print("== the policy must be provable: signed bundles")
K1 = os.path.join(TMP, "signer.key")
K2 = os.path.join(TMP, "other.key")
kg1 = run("policy", "keygen", "--out", K1)
kg2 = run("policy", "keygen", "--out", K2)
check("the tests can create signing keys", kg1.returncode == 0 and kg2.returncode == 0,
      kg1.stderr + kg2.stderr)

BUNDLE = os.path.join(TMP, "signed.bundle")
sg = run("policy", "sign", POL, "--key", K1, "--out", BUNDLE)
check("the gate's policy can be signed", sg.returncode == 0 and os.path.exists(BUNDLE), sg.stderr)


def pub_of(bundle, name):
    pub = json.loads(open(bundle).read())["pub"]
    path = os.path.join(TMP, name)
    with open(path, "w") as f:
        f.write(pub + "\n")
    return path


PUB = pub_of(BUNDLE, "signer.pub")
OTHER_BUNDLE = os.path.join(TMP, "other.bundle")
run("policy", "sign", POL, "--key", K2, "--out", OTHER_BUNDLE)
OTHER_PUB = pub_of(OTHER_BUNDLE, "other.pub")

check("policy verify accepts the bundle the gate is about to use",
      run("policy", "verify", BUNDLE, "--pub", PUB).returncode == 0)

r = run("gate", good, "--policy", BUNDLE, "--pub", PUB)
check("a signed bundle gates the log like a policy file", r.returncode == 0,
      r.stdout + r.stderr)
check("the gate prints which bundle and key it used",
      "policy bundle:" in r.stdout and "signed ed25519" in r.stdout, r.stdout)
check("the pass line names the bundle path", BUNDLE in r.stdout, r.stdout)
r = run("gate", good, "--policy", BUNDLE, "--pub", PUB, "--require-signed")
check("--require-signed with a signed bundle is the CI form and passes", r.returncode == 0,
      r.stdout + r.stderr)

r = run("gate", evil, "--policy", BUNDLE, "--pub", PUB)
check("a signed policy still fails the log that contradicts it", r.returncode == 1, r.stdout)
check("the signed-policy finding names the host", "evil.example" in r.stdout, r.stdout)

r = run("gate", tampered, "--policy", BUNDLE, "--pub", PUB)
check("a tampered log still exits 3 under a signed policy", r.returncode == 3,
      r.stdout + r.stderr)

r = run("gate", good, "--policy", BUNDLE)
check("a signed bundle without --pub exits 2", r.returncode == 2, r.stdout + r.stderr)
check("and says to pass the public key", "--pub" in r.stderr, r.stderr)

r = run("gate", good, "--policy", BUNDLE, "--pub", OTHER_PUB)
check("a bundle signed by another key exits 3", r.returncode == 3, r.stdout + r.stderr)
check("the wrong-key refusal names the field", 'field "pub"' in r.stderr, r.stderr)

UNSIGNED = os.path.join(TMP, "unsigned.bundle")
run("policy", "sign", POL, "--out", UNSIGNED)
r = run("gate", good, "--policy", UNSIGNED, "--require-signed")
check("an unsigned bundle exits 3", r.returncode == 3, r.stdout + r.stderr)
check("an unsigned bundle is UNPROVEN, not a pass", "UNPROVEN" in r.stderr and "PASS" not in r.stdout,
      r.stdout + r.stderr)
check("an unsigned bundle gives no policy verdict", "FAIL:" not in r.stdout, r.stdout)
r = run("gate", good, "--policy", UNSIGNED)
check("an unsigned bundle exits 3 even without --require-signed", r.returncode == 3,
      r.stdout + r.stderr)

EDITED = os.path.join(TMP, "edited.bundle")
b = json.loads(open(BUNDLE).read())
b["sha256"] = ("0" if b["sha256"][0] != "0" else "1") + b["sha256"][1:]
open(EDITED, "w").write(json.dumps(b, separators=(",", ":")) + "\n")
r = run("gate", good, "--policy", EDITED, "--pub", PUB)
check("a bundle edited after signing exits 3", r.returncode == 3, r.stdout + r.stderr)
check("the edit refusal names the field", "sha256" in r.stderr, r.stderr)

r = run("gate", good, "--policy", POL, "--require-signed")
check("--require-signed refuses a plain policy file with exit 3", r.returncode == 3,
      r.stdout + r.stderr)
check("the refusal explains how to sign it", "policy sign" in r.stderr, r.stderr)
r = run("gate", good, "--policy", POL, "--pub", PUB)
check("--pub without a bundle exits 3", r.returncode == 3, r.stdout + r.stderr)
r = run("gate", good, "--policy", POL)
check("a plain policy file still works without those flags", r.returncode == 0,
      r.stdout + r.stderr)

sum_proven = os.path.join(TMP, "sum-proven.md")
run("gate", good, "--policy", UNSIGNED, "--summary", sum_proven)
text = open(sum_proven).read() if os.path.exists(sum_proven) else ""
check("an unproven policy writes its own summary heading", "NO VERDICT" in text, text)
check("that summary claims no verdict either way",
      "gate: PASS" not in text and "gate: FAIL" not in text, text)
check("that summary says it is not a policy finding", "not a policy finding" in text, text)

print("== through the real proxy")


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


origin = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=origin.serve_forever, daemon=True).start()
ORIGIN_PORT = origin.server_address[1]
RPOL = policy("real.conf", "mode = enforce\nallow = 127.0.0.1\nallow_private = 127.0.0.1\n"
                           "allow_ports = %d\n" % ORIGIN_PORT)
RLOG = os.path.join(TMP, "real.jsonl")
p = subprocess.Popen([BIN, "proxy", "--policy", RPOL, "--log", RLOG, "--listen", "127.0.0.1:0"],
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENV)
pport = int(p.stdout.readline().strip().rsplit(":", 1)[1])
for auth in ("127.0.0.1:%d" % ORIGIN_PORT, "blocked.example:443"):
    s = socket.create_connection(("127.0.0.1", pport), timeout=10)
    s.sendall(("CONNECT %s HTTP/1.1\r\n\r\n" % auth).encode())
    s.recv(4096)
    s.close()
p.send_signal(signal.SIGTERM)
try:
    p.communicate(timeout=10)
except subprocess.TimeoutExpired:
    p.kill()
    p.communicate()

r = run("gate", RLOG, "--policy", RPOL)
check("a real proxy session with a blocked attempt fails the gate", r.returncode == 1,
      r.stdout + r.stderr)
check("the real session's blocked host is named", "blocked.example" in r.stdout, r.stdout)
check("the real session's allowed connection is not a finding",
      r.stdout.count("127.0.0.1") == 0, r.stdout)

allow_all = policy("allow-all.conf", "mode = enforce\nallow = 127.0.0.1\nallow = blocked.example\n"
                                     "allow_private = 127.0.0.1\nallow_ports = %d\nallow_ports = 443\n"
                                     % ORIGIN_PORT)
r = run("gate", RLOG, "--policy", allow_all)
check("a block recorded under an older policy still fails a widened policy", r.returncode == 1,
      r.stdout)

origin.shutdown()

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
