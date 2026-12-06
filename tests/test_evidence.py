#!/usr/bin/env python3
"""Tests for `agentweir evidence`."""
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
    d = tempfile.mkdtemp(prefix="aw-ev-")
    # build a small valid log via demo? use agentweir demo in temp dir
    dd = tempfile.mkdtemp(prefix="aw-dem-")
    r = subprocess.run([BIN, "demo"], capture_output=True, text=True, env=ENV, cwd=dd, timeout=120)
    out = r.stdout + r.stderr
    audit = None
    for line in out.splitlines():
        if "scratch dir kept at" in line:
            dpath = line.split("scratch dir kept at:")[-1].strip()
            cand = os.path.join(dpath, "audit.jsonl")
            if os.path.exists(cand):
                audit = cand
    if audit is None:
        for root,_,files in os.walk("/tmp"):
            for fn in files:
                if fn == "audit.jsonl" and "agentweir-demo" in root:
                    audit = os.path.join(root, fn)
    check("demo log exists", audit is not None)
    if not audit:
        print(f"{passed} passed, {failed} failed"); sys.exit(1)
    out = os.path.join(d, "report.html")
    r = subprocess.run([BIN, "evidence", audit, "--out", out], capture_output=True, text=True, env=ENV)
    html = open(out).read() if os.path.exists(out) else ""
    check("evidence exits 0", r.returncode == 0, r.stderr)
    check("VALID badge", "Chain verification: VALID" in html)
    check("hosts section", "Hosts contacted" in html)
    check("blocked section", "Blocked attempts" in html)
    check("limitations section", "Limitations (auto-generated)" in html)
    check("print CSS", "@media print" in html)

    # tampered log -> FAILED
    bad = os.path.join(d, "bad.jsonl")
    s = open(audit).read()
    open(bad, "w").write(s.replace("example.com", "evil.com", 1))
    badout = os.path.join(d, "bad.html")
    r2 = subprocess.run([BIN, "evidence", bad, "--out", badout], capture_output=True, text=True, env=ENV)
    badhtml = open(badout).read() if os.path.exists(badout) else ""
    check("tampered exits non-zero", r2.returncode != 0)
    check("FAILED banner", "Chain verification: FAILED" in badhtml)

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)

if __name__ == "__main__":
    main()
