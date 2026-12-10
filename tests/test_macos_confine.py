#!/usr/bin/env python3
"""macOS seatbelt confinement: `run --confine` stops a direct socket.

Usage: python3 tests/test_macos_confine.py ./agentweir

This is the check `docs/macos-confinement.md` asks for: inside a confined run,
a program that ignores the proxy and opens a raw TCP connection to 1.1.1.1 must
be denied, while a request through the proxy to an allowed host must still work.
The log must say the kernel enforced it (`net.confine`, `confidence: enforced`)
before `proc.exec`, and the chain must verify.

It needs macOS and /usr/bin/sandbox-exec. On any other OS it prints SKIP and
exits 0; CI only runs it on macos-latest.
"""
import json, os, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
TMP = tempfile.mkdtemp(prefix="aw-mac-")
passed = failed = 0


def annotate(msg):
    """Publish a failure as a GitHub annotation, because a job log needs a
    token to read while annotations do not."""
    if os.environ.get("GITHUB_ACTIONS"):
        one = " ".join(str(msg).split())[:1200]
        print("::error title=macOS confinement::" + one.replace("%", "%25").replace("\r", ""))


def _crash(exc_type, exc, tb):
    import traceback
    text = "".join(traceback.format_exception(exc_type, exc, tb))
    print(text)
    annotate("test crashed: " + text[-900:])
    print("\n0 passed, 1 failed")
    sys.exit(1)


sys.excepthook = _crash


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name, detail)
        annotate(name + ": " + detail)


if sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK):
    print("SKIP macOS confinement - needs macOS and /usr/bin/sandbox-exec (this is %s)" % sys.platform)
    print("\n0 passed, 0 failed, 1 skipped")
    sys.exit(0)

policy = os.path.join(TMP, "allow.conf")
with open(policy, "w") as f:
    f.write("mode = enforce\n"
            "allow = example.com\n"
            "allow_ports = 80\n"
            "allow_ports = 443\n")

# The child reports what happened as JSON, so the assertions are about the
# kernel's answer, not about what a command chose to print.
CHILD = r'''
import json, socket, urllib.request
out = {}
try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=5)
    s.close()
    out["direct_public"] = "connected"
except OSError as e:
    out["direct_public"] = "%s: %s" % (type(e).__name__, e)
try:
    r = urllib.request.urlopen("https://example.com/", timeout=20)
    out["proxied"] = r.status
except Exception as e:
    out["proxied"] = "%s: %s" % (type(e).__name__, e)
print(json.dumps(out))
'''

log = os.path.join(TMP, "audit.jsonl")
r = subprocess.run([BIN, "run", "--confine", "--policy", policy, "--log", log,
                    "--agent", "mac-confined", "--", sys.executable, "-c", CHILD],
                   capture_output=True, text=True, timeout=180)
check("a confined run exits 0", r.returncode == 0,
      "exit %d\nstdout:\n%s\nstderr:\n%s" % (r.returncode, r.stdout, r.stderr))

lines = [l for l in r.stdout.splitlines() if l.strip().startswith("{")]
child = json.loads(lines[-1]) if lines else {}
direct = str(child.get("direct_public", "missing"))
check("a direct socket to 1.1.1.1 is denied", direct != "connected" and direct != "missing", direct)
check("the denial comes from the sandbox, not a refused port",
      "not permitted" in direct.lower() or "EPERM" in direct or "PermissionError" in direct, direct)
check("a proxied request to an allowed host still works",
      str(child.get("proxied", "")).startswith("2") or str(child.get("proxied", "")).startswith("3"),
      str(child.get("proxied")))

recs = []
if os.path.exists(log):
    recs = [json.loads(l) for l in open(log).read().splitlines() if l.strip()]
confine = [x for x in recs if x["type"] == "net.confine"]
types = [x["type"] for x in recs]
check("the log holds exactly one net.confine record", len(confine) == 1, str(types[:6]))
c0 = confine[0] if confine else {}
check("the record says the kernel enforced it", c0.get("confidence") == "enforced", str(c0.get("confidence")))
check("the record names the seatbelt mechanism", "seatbelt" in json.dumps(c0.get("data", "")),
      json.dumps(c0.get("data", ""))[:300])
check("the record is written before the command starts",
      "net.confine" in types and "proc.exec" in types and types.index("net.confine") < types.index("proc.exec"),
      str(types[:4]))
check("the direct attempt never reached the proxy",
      not any(x.get("type") == "net.connect" and x.get("host") == "1.1.1.1" for x in recs),
      str([x.get("host") for x in recs if x.get("type") == "net.connect"]))

v = subprocess.run([BIN, "verify", log], capture_output=True, text=True)
check("the confined run's log verifies", v.returncode == 0, v.stderr)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
