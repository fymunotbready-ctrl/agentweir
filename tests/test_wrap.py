#!/usr/bin/env python3
"""Tests for `agentweir wrap` (monitor-mode orchestration)."""
import os, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
passed = failed = 0

def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name, detail)

def main():
    d = tempfile.mkdtemp(prefix="aw-wrap-")
    log = os.path.join(d, "w.jsonl")
    policy = os.path.join(d, "p.conf")
    with open(policy, "w") as f:
        f.write("mode = monitor\nallow = localhost\nallow = 127.0.0.1\n")
    fake = os.path.join(d, "fake.sh")
    with open(fake, "w") as f:
        f.write("#!/bin/sh\n")
        f.write("curl -s -o /dev/null http://127.0.0.1:1/ 2>/dev/null || true\n")
        f.write("curl -s -o /dev/null -m 2 https://example.com 2>/dev/null || true\n")
        f.write("echo wrapped-ok\n")
    os.chmod(fake, 0o755)

    r = subprocess.run([BIN, "wrap", "--policy", policy, "--log", log, "--", "sh", fake],
                       capture_output=True, text=True, env=ENV, timeout=120)
    out = r.stdout + r.stderr
    check("wrap exits 0", r.returncode == 0, out)
    check("wrap warns about node fetch", "Node.js built-in fetch" in out, out)
    check("log created", os.path.exists(log) and os.path.getsize(log) > 0, out)
    # verify chain
    v = subprocess.run([BIN, "verify", log], capture_output=True, text=True, env=ENV)
    check("chain valid", v.returncode == 0 and "chain valid" in (v.stdout + v.stderr), v.stdout + v.stderr)
    # at least one net.connect record
    n = 0
    with open(log) as f:
        for line in f:
            if '"net.connect"' in line:
                n += 1
    check("net.connect recorded", n >= 1, f"count={n}")

    # A policy that enforces must not be described as monitor mode.
    epolicy = os.path.join(d, "e.conf")
    with open(epolicy, "w") as f:
        f.write("mode = enforce\nallow = localhost\nallow = 127.0.0.1\n")
    elog = os.path.join(d, "e.jsonl")
    r2 = subprocess.run([BIN, "wrap", "--policy", epolicy, "--log", elog, "--", "sh", "-c", "true"],
                        capture_output=True, text=True, env=ENV, timeout=120)
    out2 = r2.stdout + r2.stderr
    check("wrap reports an enforcing policy as enforce",
          "mode = enforce" in out2 and "MONITOR mode" not in out2, out2)

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)

if __name__ == "__main__":
    main()
