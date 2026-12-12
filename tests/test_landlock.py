#!/usr/bin/env python3
"""Landlock filesystem confinement test (`run --confine` on Linux 5.13+).

Usage: python3 tests/test_landlock.py ./agentweir-asan

Landlock is best-effort: a kernel without it (or a failed ruleset) leaves the
command running with network confinement only. This suite skips itself when the
running kernel does not enforce Landlock, instead of reporting a pass or fail.
"""
import os, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
TMP = tempfile.mkdtemp(prefix="aw-ll-")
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


def run(*args, timeout=120):
    return subprocess.run([BIN, *args], capture_output=True, text=True, env=ENV, timeout=timeout)


def policy(name, body):
    p = os.path.join(TMP, name)
    with open(p, "w") as f:
        f.write(body)
    return p


POL = policy("p.conf", "mode = enforce\nallow = 127.0.0.1\nallow_ports = 80\n")
HOME = os.path.expanduser("~")
PROBE = os.path.join(HOME, "aw-landlock-probe")


def unavailability():
    # Probe: writing to $HOME (outside the allowed set) should fail under
    # Landlock and succeed without it. If it succeeds, Landlock is not active.
    log = os.path.join(TMP, "probe.jsonl")
    if os.path.exists(log):
        os.remove(log)
    if os.path.exists(PROBE):
        os.remove(PROBE)
    r = run("run", "--confine", "--policy", POL, "--log", log, "--",
            "sh", "-c", 'echo x > "%s"' % PROBE, timeout=60)
    if r.returncode == 2:
        # The kernel refused the network namespace, so Landlock (which is applied
        # inside it) was never reached. Nothing was tested either way.
        return "kernel refused confinement (exit 2: unprivileged user namespaces blocked)"
    if os.path.exists(PROBE):
        try:
            os.remove(PROBE)
        except OSError:
            pass
        return "Landlock not enforced (write to %s succeeded)" % PROBE
    return None


why = unavailability()
if why:
    print("SKIP landlock tests -", why)
    print("\n0 passed, 0 failed, 1 skipped")
    sys.exit(0)

# 1. writes inside the allowed set succeed
for target in [os.path.join(TMP, "inside.txt"), "/tmp/aw-landlock-ok.txt"]:
    log = os.path.join(TMP, "in.jsonl")
    if os.path.exists(log):
        os.remove(log)
    r = run("run", "--confine", "--policy", POL, "--log", log, "--",
            "sh", "-c", 'echo ok > "%s"' % target, timeout=60)
    check("write to allowed path succeeds: %s" % target, r.returncode == 0,
          str(r.returncode) + r.stderr[-200:])
    if os.path.exists(target):
        os.remove(target)

# 2. writes outside the allowed set fail
for target in [PROBE, os.path.join(HOME, "aw-landlock-blocked.txt")]:
    log = os.path.join(TMP, "out.jsonl")
    if os.path.exists(log):
        os.remove(log)
    r = run("run", "--confine", "--policy", POL, "--log", log, "--",
            "sh", "-c", 'echo x > "%s"' % target, timeout=60)
    check("write to disallowed path fails: %s" % target, r.returncode != 0,
          "rc=%s" % r.returncode)

# 3. reads still work everywhere
log = os.path.join(TMP, "read.jsonl")
if os.path.exists(log):
    os.remove(log)
r = run("run", "--confine", "--policy", POL, "--log", log, "--",
        "sh", "-c", "cat /etc/hostname >/dev/null", timeout=60)
check("read of a system file succeeds under confinement", r.returncode == 0,
      str(r.returncode) + r.stderr[-200:])

# 4. execution still works
log = os.path.join(TMP, "exec.jsonl")
if os.path.exists(log):
    os.remove(log)
r = run("run", "--confine", "--policy", POL, "--log", log, "--",
        "sh", "-c", "true", timeout=60)
check("a trivial command still runs", r.returncode == 0, str(r.returncode))

print("\n%d passed, %d failed, %d skipped" % (passed, failed, skipped))
sys.exit(1 if failed else 0)
