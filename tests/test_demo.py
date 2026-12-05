#!/usr/bin/env python3
"""End-to-end test of the first-run path a new user takes.

selftest -> init -> demo -> (the demo's own checks) -> audit -> verify

The demo is the one thing a new user runs first, so this fails if its log is
missing any record the README says it shows. It used to be covered by a CI step
that piped the output through `|| true` and grepped for a path, which could not
fail on a wrong demo.

    python3 tests/test_demo.py ./agentweir

Only the installer's argument handling is checked here; tests/test_install.sh
covers its download, checksum and --demo path against a locally served release.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
SECRET = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
LOG_RE = re.compile(r"/tmp/agentweir-demo-[A-Za-z0-9]+/audit\.jsonl")

results = []


def check(name, ok, detail=""):
    results.append(ok)
    line = ("PASS " if ok else "FAIL ") + name
    if not ok and detail:
        line += "\n      " + detail
    print(line)


def run(args, **kw):
    return subprocess.run([BIN] + args, capture_output=True, text=True, **kw)


def read_events(path):
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def main():
    scratch = tempfile.mkdtemp(prefix="agentweir-demo-test-")
    demo_dir = None
    try:
        r = run(["selftest"])
        check("selftest exits 0", r.returncode == 0, r.stderr.strip())
        check("selftest prints 4 PASS", r.stdout.count("PASS") == 4, r.stdout.strip())

        policy = os.path.join(scratch, "policy.conf")
        r = run(["init", policy])
        ok = r.returncode == 0 and os.path.isfile(policy)
        check("init writes a policy file", ok, r.stderr.strip())
        body = open(policy, encoding="utf-8").read() if ok else ""
        check("starter policy is enforce mode with comments",
              "mode = enforce" in body and body.lstrip().startswith("#"), body[:120])

        r = run(["demo"])
        out = r.stdout + r.stderr
        print(out, end="")
        check("demo exits 0", r.returncode == 0, out[-800:])
        check("demo reports DEMO OK", "DEMO OK" in out)

        m = LOG_RE.search(out)
        check("demo prints its audit log path", m is not None, out[-400:])
        log = m.group(0) if m else ""
        if log:
            demo_dir = os.path.dirname(log)
            check("demo log exists", os.path.isfile(log), log)

        events = read_events(log) if log and os.path.isfile(log) else []
        net = [e for e in events
               if e.get("type") == "net.connect" and e.get("decision") == "deny"
               and e.get("host") == "example.com"]
        check("log has the blocked connection", bool(net))

        created = [e for e in events
                   if e.get("type") == "file.write"
                   and (e.get("data") or {}).get("path") == "out.txt"
                   and (e.get("data") or {}).get("change") == "created"]
        check("log has the created file", bool(created))

        deleted = [e for e in events
                   if e.get("type") == "file.delete"
                   and (e.get("data") or {}).get("path") == "delete-me.txt"
                   and (e.get("data") or {}).get("change") == "deleted"]
        check("log has the deleted file", bool(deleted))

        emitted = [e for e in events
                   if e.get("layer") == "emit" and e.get("confidence") == "best_effort"]
        check("log has the agent's self-reported event", bool(emitted))

        raw = open(log, encoding="utf-8").read() if log and os.path.isfile(log) else ""
        check("fake token is redacted", SECRET not in raw and "[REDACTED:" in raw)

        r = run(["verify", log])
        check("chain verifies", r.returncode == 0 and "chain valid" in r.stdout, r.stdout.strip())

        r = run(["audit", log])
        check("audit prints the record list", r.returncode == 0 and "Records:" in r.stdout,
              r.stdout.strip()[:400])
        check("audit summary names the files it recorded",
              "out.txt" in r.stdout and "delete-me.txt" in r.stdout,
              r.stdout.strip()[:600])

        # The installer's argument handling is the part of install.sh that can be
        # checked without a published release; its download path needs the network.
        installer = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 os.pardir, "install.sh")
        if os.path.isfile(installer):
            r = subprocess.run(["sh", installer, "--help"], capture_output=True, text=True)
            out = r.stdout + r.stderr
            check("install.sh --help exits 0 and documents --demo",
                  r.returncode == 0 and "--demo" in out, out.strip()[:300])
            r = subprocess.run(["sh", installer, "--nope"], capture_output=True, text=True)
            out = r.stdout + r.stderr
            check("install.sh rejects an unknown flag before downloading anything",
                  r.returncode != 0 and "unknown argument" in out, out.strip()[:300])
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        if demo_dir:
            shutil.rmtree(demo_dir, ignore_errors=True)

    passed, total = sum(results), len(results)
    print("\n%d/%d checks passed" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
