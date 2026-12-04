#!/usr/bin/env python3
"""Negative/fuzz tests for proxy, redaction and audit-chain tamper detection."""
import os
import random
import socket
import string
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./agentweir"
failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name} {detail}")
        failures.append(name)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


tmp = tempfile.TemporaryDirectory()

# ---------- redaction ----------
print("redaction")
secrets = [
    "sk-" + "a" * 32,
    "AKIA" + "B" * 16,
    "ghp_" + "c" * 36,
    "password=hunter2",
    "Authorization: Bearer abcdef123456",
]
for s in secrets:
    r = subprocess.run([BIN, "redact"], input=f"hello {s} bye\n", capture_output=True, text=True)
    check(f"redacts {s[:12]}...", r.returncode == 0 and s not in r.stdout, r.stdout[:80])

# random fuzz: must not crash on arbitrary bytes
random.seed(7)
blob = "".join(random.choice(string.printable) for _ in range(20000))
r = subprocess.run([BIN, "redact"], input=blob, capture_output=True, text=True)
check("redact random blob no crash", r.returncode == 0)
r = subprocess.run([BIN, "redact"], input=bytes(random.getrandbits(8) for _ in range(20000)),
                   capture_output=True)
check("redact random bytes no crash", r.returncode == 0)

# ---------- audit chain tamper ----------
print("audit chain")
log = os.path.join(tmp.name, "audit.jsonl")
for i in range(5):
    ev = '{"type":"tool.call","decision":"allow","reason":"r","data":{"tool":"t%d"}}' % i
    r = subprocess.run([BIN, "emit", "--log", log], input=ev, capture_output=True, text=True)
    check(f"emit {i}", r.returncode == 0, r.stderr[:80])

r = subprocess.run([BIN, "verify", log], capture_output=True, text=True)
check("verify clean chain", r.returncode == 0, r.stdout[-120:] + r.stderr[-120:])

# tamper a line
with open(log) as f:
    lines = f.readlines()
if lines:
    lines[2] = lines[2].replace('"allow"', '"deny"')
    with open(log, "w") as f:
        f.writelines(lines)
    r = subprocess.run([BIN, "verify", log], capture_output=True, text=True)
    check("verify detects tamper", r.returncode != 0, r.stdout[-120:])
else:
    check("verify detects tamper", False, "no events were written")

# truncation: remove last line, chain should fail or rotation check fail
with open(log) as f:
    lines = f.readlines()
if len(lines) > 1:
    with open(log, "w") as f:
        f.writelines(lines[:-1])
    r = subprocess.run([BIN, "verify", log], capture_output=True, text=True)
    check("verify detects truncation", r.returncode != 0, r.stdout[-120:])

# ---------- proxy malformed input ----------
print("proxy")
policy = os.path.join(tmp.name, "p.conf")
with open(policy, "w") as f:
    f.write("mode = enforce\nallow = example.com\nallow_ports = 80\n")

port = free_port()
proc = subprocess.Popen([BIN, "proxy", "--policy", policy, "--listen", f"127.0.0.1:{port}"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.7)
try:
    for i in range(60):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1)
            payload = bytes(random.getrandbits(8) for _ in range(random.randint(0, 400)))
            if i % 3 == 0:
                payload = b"CONNECT " + payload
            s.sendall(payload)
            s.settimeout(0.2)
            try:
                s.recv(64)
            except Exception:
                pass
            s.close()
        except Exception:
            pass
    check("proxy survives 60 malformed requests", proc.poll() is None)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except Exception:
        proc.kill()
    tmp.cleanup()

if failures:
    print("FAILURES:", failures)
    sys.exit(1)
print("FUZZ SURFACE PASSED")
