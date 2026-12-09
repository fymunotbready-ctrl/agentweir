#!/usr/bin/env python3
"""Fleet tests: many logs and bundles, one report.

Usage: python3 tests/test_fleet.py ./agentweir-asan

Every check names what it asserts. The point of `fleet` is that it never merges
chains: a row is one source, checked on its own. These checks hold it to that.
"""
import json, os, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
TMP = tempfile.mkdtemp(prefix="aw-fleet-")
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


def run(*args, stdin=None):
    return subprocess.run([BIN, *args], capture_output=True, text=True, input=stdin,
                          env=ENV, cwd=TMP)


def emit(log, n, reason):
    payload = json.dumps({"type": "note", "reason": reason, "decision": "allow"})
    r = run("emit", "--log", log, stdin=payload)
    assert r.returncode == 0, r.stderr


def lines(log):
    return [json.loads(l) for l in open(log).read().splitlines() if l.strip()]


# Three sources: one log, one log with a signed checkpoint, one bundle.
one = os.path.join(TMP, "laptop-01.jsonl")
two = os.path.join(TMP, "laptop-02.jsonl")
for i in range(3):
    emit(one, i, "step one")
for i in range(5):
    emit(two, i, "step two")

key = os.path.join(TMP, "team.key")
r = run("policy", "keygen", "--out", key)
check("a key is created for the checkpoint", r.returncode == 0, r.stderr)
r = run("checkpoint", two, "--key", key)
check("a signed checkpoint is written", r.returncode == 0, r.stderr)

bundle = os.path.join(TMP, "laptop-03.zip")
r = run("evidence", two, "--bundle", bundle)
check("a bundle is written", r.returncode == 0, r.stderr)

# 1. all three sources verify
html = os.path.join(TMP, "fleet.html")
r = run("fleet", one, two, bundle, "--key", key, "--out", html)
check("fleet exits 0 when every source verifies", r.returncode == 0, r.stdout + r.stderr)
check("the report says how many sources it read", "fleet: 3 source(s)" in r.stdout, r.stdout)
check("one row per source, named", all(n in r.stdout for n in
                                       ("laptop-01.jsonl", "laptop-02.jsonl", "laptop-03.zip")), r.stdout)
check("the row counts the records", "     3 " in r.stdout and "     5 " in r.stdout, r.stdout)
check("the totals line adds the records up", "totals: 3 OK, 0 FAILED, 0 UNPROVEN, 13 records" in r.stdout, r.stdout)
check("a checked signature is reported as matching",
      "matches" in r.stdout, r.stdout)
check("a log with no checkpoint is shown as none", "none" in r.stdout, r.stdout)

# Without the key a signed checkpoint cannot be checked: that is unproven, not a pass.
r = run("fleet", two)
check("an unchecked signed checkpoint exits 3", r.returncode == 3, r.stdout + str(r.returncode))
check("an unchecked signed checkpoint is marked UNPROVEN",
      "UNPROVEN" in r.stdout and "laptop-02.jsonl" in r.stdout, r.stdout)
check("the reason names the missing key", "pass --key FILE" in r.stdout, r.stdout)
check("fleet states that a row is not a complete fleet",
      "does not say the fleet is complete" in r.stdout, r.stdout)
check("the html report is written", os.path.exists(html) and os.path.getsize(html) > 500, html)
page = open(html).read()
check("the html report lists every source", all(n in page for n in
                                                ("laptop-01.jsonl", "laptop-02.jsonl", "laptop-03.zip")), page[:400])
check("the html report prints its own limits",
      "does not merge" in page and "HTTPS content is not inspected" in page, page[:400])

# 2. a bundle row carries the same numbers as the log it came from
bundle_only = run("fleet", bundle, "--key", key)
check("a bundle alone verifies", bundle_only.returncode == 0, bundle_only.stdout)
check("the bundle row counts the records inside it", "     5 " in bundle_only.stdout, bundle_only.stdout)
check("the bundle row checks the checkpoint inside it", "matches" in bundle_only.stdout,
      bundle_only.stdout)
bundle_nokey = run("fleet", bundle)
check("a signed bundle without the key is unproven, not passed",
      bundle_nokey.returncode == 3 and "UNPROVEN" in bundle_nokey.stdout, bundle_nokey.stdout)

# 3. a tampered source fails, and the exit code is 3 (no judgement)
tampered = os.path.join(TMP, "laptop-04.jsonl")
emit(tampered, 0, "one")
raw = open(tampered).read()
open(tampered, "w").write(raw.replace("one", "two"))
r = run("fleet", one, tampered)
check("a tampered source makes fleet exit 3", r.returncode == 3, str(r.returncode) + r.stdout)
check("the tampered row says FAILED", "FAILED" in r.stdout and "laptop-04.jsonl" in r.stdout, r.stdout)
check("the failure names the reason", "hash mismatch" in r.stdout, r.stdout)
check("the good row still says OK", "laptop-01.jsonl" in r.stdout and "OK" in r.stdout, r.stdout)

# 4. a truncated log with a checkpoint is a failure, not a silent pass
truncated = os.path.join(TMP, "laptop-05.jsonl")
for i in range(4):
    emit(truncated, i, "keep")
run("checkpoint", truncated, "--key", key)
keep = open(truncated).read().splitlines()[:2]
open(truncated, "w").write("\n".join(keep) + "\n")
r = run("fleet", truncated, "--key", key)
check("a truncated log with a checkpoint fails the row", r.returncode == 3, r.stdout)
check("the truncation is named", "truncated" in r.stdout or "MISMATCH" in r.stdout, r.stdout)

# 5. a missing file is a failed row, not a crash and not a pass
r = run("fleet", one, os.path.join(TMP, "not-here.zip"))
check("a missing source cannot pass", r.returncode == 3, str(r.returncode) + r.stdout)
check("a missing source is named", "not-here.zip" in r.stdout and "cannot read" in r.stdout, r.stdout)

# 6. usage
r = run("fleet")
check("fleet with no source exits 2", r.returncode == 2, str(r.returncode) + r.stdout)
check("the usage line is shown", "agentweir fleet SOURCE" in r.stderr, r.stderr)
r = run("fleet", one, "--nope")
check("an unknown option exits 2", r.returncode == 2, str(r.returncode))

# 7. a retained log is still a valid fleet source
retained = os.path.join(TMP, "retained.jsonl")
r = run("retain", two, "--before", "2020-01-01", "--out", retained)
check("a retained copy is written", r.returncode == 0, r.stderr)
r = run("fleet", retained)
check("a retained log verifies as a source", r.returncode == 0, r.stdout)
check("a retained copy with no checkpoint beside it says none",
      "none" in r.stdout, r.stdout)

print()
print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
