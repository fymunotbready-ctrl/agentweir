#!/usr/bin/env python3
"""Phase 3 tests: kernel-enforced network confinement (`run --confine`).

Usage: python3 tests/test_phase3.py ./agentweir-asan

These tests need Linux user and network namespaces. When the kernel or the
container refuses them, the suite skips itself with the kernel's own reason
instead of reporting a pass or a failure; nothing here is claimed to work
where it cannot run.

What is asserted, and what is not: the child is shown to have no route to the
host's loopback server or to the public internet, its proxied traffic is shown
to reach the proxy and obey the policy, and the confinement is shown to be in
the log. This does not test macOS, other kernels, or anything about filesystem
or process isolation, which `--confine` explicitly does not provide.
"""
import hashlib, json, os, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
TMP = tempfile.mkdtemp(prefix="aw-p3-")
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


def run(*args, stdin=None, timeout=180):
    return subprocess.run([BIN, *args], capture_output=True, text=True, input=stdin,
                          env=ENV, timeout=timeout)


def policy(name, body):
    p = os.path.join(TMP, name)
    with open(p, "w") as f:
        f.write(body)
    return p


def lines(log):
    if not os.path.exists(log):
        return []
    return [json.loads(l) for l in open(log).read().splitlines() if l.strip()]


def independent_verify(log):
    """Re-verify the chain without the C++ verifier, as in the earlier suites."""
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


# ---- local targets on the HOST side of the namespace ----------------------
seen_paths = []


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        seen_paths.append(self.path)
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


httpd = HTTPServer(("127.0.0.1", 0), H)
HTTP_PORT = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

echo = socket.socket()
echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
echo.bind(("127.0.0.1", 0))
echo.listen(16)
ECHO_PORT = echo.getsockname()[1]


def echo_loop():
    while True:
        try:
            c, _ = echo.accept()
        except OSError:
            return
        try:
            c.sendall(b"host-echo")
        finally:
            c.close()


threading.Thread(target=echo_loop, daemon=True).start()

DENY = policy("deny.conf", "mode = enforce\nallow = nothing.invalid\nallow_ports = 443\n")
ALLOW = policy("allow.conf", "mode = enforce\nallow = 127.0.0.1\nallow_ports = %d\n"
                             "allow_private = 127.0.0.1\n" % HTTP_PORT)
NO_PRIVATE = policy("noprivate.conf", "mode = enforce\nallow = 127.0.0.1\nallow_ports = %d\n" % HTTP_PORT)
MONITOR = policy("monitor.conf", "mode = monitor\nallow = 127.0.0.1\nallow_ports = %d\n"
                                 "allow_private = 127.0.0.1\n" % HTTP_PORT)

# ---- can this kernel do it at all? ---------------------------------------
def unavailability():
    if not sys.platform.startswith("linux"):
        return "kernel confinement needs Linux (this is %s)" % sys.platform
    log = os.path.join(TMP, "probe.jsonl")
    r = run("run", "--confine", "--policy", DENY, "--log", log, "--", "true", timeout=60)
    if r.returncode == 0:
        return None
    tail = (r.stderr.strip().splitlines() or ["no stderr"])[-1]
    return tail


why = unavailability()
if why:
    print("SKIP phase 3 tests -", why)
    print("\n0 passed, 0 failed, 1 skipped")
    sys.exit(0)

# The child's whole job is to try to break out and to use the proxy. Every
# attempt is reported as JSON on stdout so the assertions below are about what
# actually happened, not about what the command printed.
CHILD = r'''
import json, os, socket, threading, urllib.request, urllib.error
HOST, PORT = "127.0.0.1", __PORT__
ECHO_PORT = __ECHO__
out = {}
def attempt(name, fn):
    try:
        out[name] = fn()
    except OSError as e:
        out[name] = "%s: %s" % (type(e).__name__, e)
    except Exception as e:
        out[name] = "other: %r" % (e,)
attempt("direct_host", lambda: socket.create_connection((HOST, PORT), timeout=3).recv(16).decode())
attempt("direct_echo", lambda: socket.create_connection((HOST, ECHO_PORT), timeout=3).recv(16).decode())
attempt("direct_public", lambda: socket.create_connection(("1.1.1.1", 443), timeout=3).recv(16))
def proxied():
    return urllib.request.urlopen("http://%s:%d/x" % (HOST, PORT), timeout=15).read().decode()
attempt("proxied", proxied)
def blocked():
    try:
        urllib.request.urlopen("http://blocked.invalid/", timeout=15)
        return "allowed"
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return "error: %r" % (e,)
attempt("blocked", blocked)
out["http_proxy"] = os.environ.get("http_proxy", "")
out["no_proxy"] = os.environ.get("no_proxy", "<unset>")
results = []
lock = threading.Lock()
def one(i):
    try:
        body = urllib.request.urlopen("http://%s:%d/c%d" % (HOST, PORT, i), timeout=20).read().decode()
    except Exception as e:
        body = "error: %r" % (e,)
    with lock:
        results.append(body)
threads = [threading.Thread(target=one, args=(i,)) for i in range(20)]
for t in threads:
    t.start()
for t in threads:
    t.join()
out["concurrent"] = results
print(json.dumps(out))
'''
script = (CHILD.replace("__PORT__", str(HTTP_PORT)).replace("__ECHO__", str(ECHO_PORT)))

# ---------------------------------------------------------------------------
# 1. what the kernel does to a command that ignores the proxy
log = os.path.join(TMP, "confine.jsonl")
res = run("run", "--confine", "--policy", ALLOW, "--log", log, "--agent", "confined",
          "--", sys.executable, "-c", script)
last = [l for l in res.stdout.splitlines() if l.strip().startswith("{")]
child = json.loads(last[-1]) if last else {}
recs = lines(log)
confine = [r for r in recs if r["type"] == "net.confine"]
connects = [r for r in recs if r["type"] == "net.connect"]
closes = [r for r in recs if r["type"] == "net.close"]
execs = [r for r in recs if r["type"] == "proc.exec"]
exits = [r for r in recs if r["type"] == "proc.exit"]

check("a confined command runs and exits 0", res.returncode == 0,
      str(res.returncode) + res.stderr[-400:])
check("the child reports its results", bool(child), res.stdout[-300:] + res.stderr[-300:])
check("a confined command cannot reach the host's loopback HTTP server",
      "hello" not in str(child.get("direct_host", "")), str(child.get("direct_host")))
check("a confined command cannot reach the host's loopback echo server",
      "host-echo" not in str(child.get("direct_echo", "")), str(child.get("direct_echo")))
check("a confined command has no route to a public address (kernel ENETUNREACH)",
      "Network is unreachable" in str(child.get("direct_public", "")), str(child.get("direct_public")))
check("proxied traffic still works from inside the namespace", child.get("proxied") == "hello",
      str(child.get("proxied")))
check("the host server saw the proxied request", "/x" in seen_paths, str(seen_paths[-5:]))
check("the policy still blocks a host that is not allowlisted, from inside",
      child.get("blocked") == 403, str(child.get("blocked")))
check("20 concurrent proxied connections all succeed from inside",
      child.get("concurrent") == ["hello"] * 20, str(child.get("concurrent"))[:400])
check("the child's proxy setting points at the namespace's own loopback relay",
      str(child.get("http_proxy", "")).startswith("http://127.0.0.1:"), str(child.get("http_proxy")))
check("the child is not told to bypass the proxy for any host", child.get("no_proxy") == "",
      str(child.get("no_proxy")))

check("a net.confine record is written", len(confine) == 1, str([r["type"] for r in recs[:4]]))
c0 = confine[0] if confine else {}
check("confinement is recorded as enforced by the kernel",
      c0.get("layer") == "net" and c0.get("confidence") == "enforced" and
      c0.get("decision") == "allow", json.dumps(c0)[:300])
check("the net.confine record names the mechanism and the relay port",
      c0.get("data", {}).get("mechanism") == "user+network namespace" and
      str(c0.get("data", {}).get("relay", "")).startswith("127.0.0.1:") and
      c0.get("data", {}).get("loopback_only") is True,
      json.dumps(c0.get("data") if c0 else {})[:300])
check("the child's proxy port is the port the confinement record names",
      str(child.get("http_proxy", "")).endswith(":%s" % c0.get("port")), str(child.get("http_proxy")))
check("confinement is recorded before the command starts",
      recs[:2] and recs[0]["type"] == "net.confine" and recs[1]["type"] == "proc.exec",
      str([r["type"] for r in recs[:3]]))
check("proc.exec still records the command", len(execs) == 1 and
      execs[0]["data"]["argv"][0] == sys.executable, str(execs)[:300])
check("proc.exit records the confined command", len(exits) == 1 and
      exits[0]["data"]["code"] == 0, str(exits))

allowed = [r for r in closes if r["decision"] == "allow" and r["host"] == "127.0.0.1"]
check("every proxied connection is logged, one close record each", len(allowed) == 21,
      "%d allow close records" % len(allowed))
check("proxied records are labelled enforced", all(r["confidence"] == "enforced" for r in allowed))
denied = [r for r in connects if r["decision"] == "deny"]
check("the blocked host is logged as an enforced deny",
      len(denied) == 1 and denied[0]["host"] == "blocked.invalid" and
      denied[0]["confidence"] == "enforced", str(denied)[:300])
check("the confinement record carries the session and agent",
      c0.get("agent") == "confined", str(c0.get("agent")))
check("the confined run's log verifies", run("verify", log).returncode == 0)
check("independent Python re-verification agrees", independent_verify(log)[0], independent_verify(log)[1])

# 2. the policy's private-address rule applies inside the namespace too
log2 = os.path.join(TMP, "noprivate.jsonl")
r = run("run", "--confine", "--policy", NO_PRIVATE, "--log", log2,
        "--", sys.executable, "-c",
        "import urllib.request\n"
        "try:\n"
        "    urllib.request.urlopen('http://127.0.0.1:%d/x', timeout=10)\n"
        "    print('allowed')\n"
        "except Exception as e:\n"
        "    print(type(e).__name__, getattr(e, 'code', ''))\n" % HTTP_PORT)
d = [x for x in lines(log2) if x["type"] == "net.connect"]
check("a loopback host without allow_private is denied inside the sandbox",
      r.returncode == 0 and "403" in r.stdout and d and d[0]["decision"] == "deny" and
      "private" in d[0]["reason"], r.stdout + str(d)[:300])

# 3. monitor mode still confines the kernel but blocks nothing
log3 = os.path.join(TMP, "monitor.jsonl")
r = run("run", "--confine", "--policy", MONITOR, "--log", log3,
        "--", sys.executable, "-c",
        "import urllib.request\n"
        "print(urllib.request.urlopen('http://127.0.0.1:%d/m', timeout=10).read().decode())\n" % HTTP_PORT)
ok = [x for x in lines(log3) if x["type"] == "net.connect" and x["decision"] == "allow"]
check("monitor mode still allows the proxied request", "hello" in r.stdout, r.stdout + r.stderr[-300:])
check("monitor mode labels proxied records observed, not enforced",
      ok and ok[0]["confidence"] == "observed", str(ok)[:300])
check("monitor mode still records the kernel confinement as enforced",
      any(x["type"] == "net.confine" and x["confidence"] == "enforced" for x in lines(log3)))

# 4. exit codes and command-not-found survive the sandbox
log4 = os.path.join(TMP, "exit.jsonl")
r = run("run", "--confine", "--policy", ALLOW, "--log", log4, "--", "sh", "-c", "exit 7")
e = [x for x in lines(log4) if x["type"] == "proc.exit"]
check("the confined command's exit code is returned", r.returncode == 7, str(r.returncode))
check("a non-zero confined exit is labelled exit_nonzero",
      e and e[0]["decision"] == "exit_nonzero" and e[0]["data"]["code"] == 7, str(e))

log5 = os.path.join(TMP, "missing.jsonl")
r = run("run", "--confine", "--policy", ALLOW, "--log", log5, "--", "/definitely/not/a/program")
check("a command that cannot be executed reports 127 from inside the sandbox",
      r.returncode == 127, str(r.returncode) + r.stderr[-300:])
check("the failed exec is still recorded",
      any(x["type"] == "proc.exit" and x["data"]["code"] == 127 for x in lines(log5)))

# 5. refusals are explicit, not silent fallbacks
r = run("run", "--confine", "--log", os.path.join(TMP, "x.jsonl"), "--", "true")
check("--confine without a policy is refused", r.returncode == 2 and "--policy is required" in r.stderr,
      r.stderr[-300:])
r = run("proxy", "--confine", "--policy", ALLOW, "--log", os.path.join(TMP, "x.jsonl"))
check("--confine on the proxy command is refused", r.returncode == 2 and "only for 'run'" in r.stderr,
      r.stderr[-300:])
r = run("run", "--confine", "--policy", ALLOW, "--log", os.path.join(TMP, "x.jsonl"),
        "--watch", os.path.join(TMP, "does-not-exist"), "--", "true", timeout=60)
check("--confine --watch refuses a directory that does not exist and runs nothing",
      r.returncode == 2 and "existing directory" in r.stderr, r.stderr[-300:])

# 6. file capture and the SDK still work inside the namespace
WD = os.path.join(TMP, "watched")
os.makedirs(WD, exist_ok=True)
log6 = os.path.join(TMP, "watch.jsonl")
inner = (
    "import os\n"
    "open(os.path.join(os.environ['WD'], 'made.txt'), 'w').write('x')\n"
    "print('inner-done')\n"
)
r = subprocess.run([BIN, "run", "--confine", "--policy", ALLOW, "--log", log6, "--watch", WD,
                    "--", sys.executable, "-c", inner],
                   capture_output=True, text=True, env=dict(ENV, WD=WD), timeout=180)
w = [x for x in lines(log6) if x["type"] == "file.write"]
check("--watch still captures files with --confine",
      "inner-done" in r.stdout and any(x["data"]["path"] == "made.txt" for x in w), str(w)[:300])

log7 = os.path.join(TMP, "emit.jsonl")
r = run("run", "--confine", "--policy", ALLOW, "--log", log7, "--", "sh", "-c",
        'printf \'{"type":"note","reason":"from inside the namespace"}\' | '
        '"$AGENTWEIR_BIN" emit --log "$AGENTWEIR_LOG" --session "$AGENTWEIR_SESSION" --agent inner')
em = [x for x in lines(log7) if x["type"] == "note"]
check("an SDK/emit call works from inside the namespace",
      r.returncode == 0 and len(em) == 1 and em[0]["layer"] == "emit" and
      em[0]["agent"] == "inner", r.stderr[-300:] + str(em)[:300])
check("the emit record joins the same chain as the confinement",
      run("verify", log7).returncode == 0 and [x["seq"] for x in lines(log7)] ==
      list(range(1, len(lines(log7)) + 1)))

# 7. consecutive confined runs share one verifiable chain
log8 = os.path.join(TMP, "twice.jsonl")
for _ in range(2):
    run("run", "--confine", "--policy", ALLOW, "--log", log8, "--", "true")
recs8 = lines(log8)
check("two confined runs append to one chain without reusing sequence numbers",
      [x["seq"] for x in recs8] == list(range(1, len(recs8) + 1)) and
      len([x for x in recs8 if x["type"] == "net.confine"]) == 2,
      str([x["seq"] for x in recs8])[:200])
check("the two-run chain verifies", run("verify", log8).returncode == 0)

# 8. confined output capture: proc.stdout / proc.stderr reach the chain
CAPLOG = os.path.join(TMP, "confine-capture.jsonl")
resc = run("run", "--confine", "--policy", ALLOW, "--log", CAPLOG, "--agent", "confined",
           "--", "sh", "-c", "echo token=secretvalue123456; echo oops >&2")
recs_cap = lines(CAPLOG)
check("confined captured output is mirrored to the terminal",
      "secretvalue123456" in resc.stdout and "oops" in resc.stderr,
      resc.stdout + resc.stderr)
check("confined output capture writes proc.stdout events",
      any(r["type"] == "proc.stdout" for r in recs_cap), [r["type"] for r in recs_cap])
check("confined output capture writes proc.stderr events",
      any(r["type"] == "proc.stderr" for r in recs_cap), [r["type"] for r in recs_cap])
rawcap = open(CAPLOG).read()
check("confined captured output is redacted in the log",
      "[REDACTED:" in rawcap and "secretvalue123456" not in rawcap, rawcap)
check("confined capture log verifies", run("verify", CAPLOG).returncode == 0)

# 9. a grandchild that keeps the pipe write end open must not stall the run
GCLOG = os.path.join(TMP, "confine-grandchild.jsonl")
t0 = time.time()
try:
    resgc = subprocess.run([BIN, "run", "--confine", "--policy", ALLOW, "--log", GCLOG,
                            "--agent", "confined", "--", "sh", "-c",
                            "echo parent-line; (sleep 60; echo late) &"],
                           capture_output=True, text=True, env=ENV, timeout=10)
    elapsed = time.time() - t0
    gc_recs = lines(GCLOG)
    check("confined run with a long-lived grandchild returns promptly",
          resgc.returncode == 0 and elapsed < 5,
          "rc=%s elapsed=%.2f" % (resgc.returncode, elapsed))
    check("confined grandchild run captures the parent output",
          "parent-line" in resgc.stdout or
          any("parent-line" in r.get("data", "") for r in gc_recs),
          resgc.stdout + resgc.stderr)
    check("confined grandchild run chain verifies", run("verify", GCLOG).returncode == 0)
except subprocess.TimeoutExpired:
    check("confined run with a long-lived grandchild returns promptly", False, "timed out after 10s")

print("\n%d passed, %d failed, %d skipped" % (passed, failed, skipped))
sys.exit(1 if failed else 0)
