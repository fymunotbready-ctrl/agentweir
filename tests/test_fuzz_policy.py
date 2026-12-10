#!/usr/bin/env python3
"""Malformed-policy fuzzing: the parser must reject or accept, never crash."""
import os
import random
import string
import subprocess
import sys
import tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "./agentweir"

# Policy syntax is "key = value"; a corpus without the separator never reaches
# the value parsers, so the seeds below use it and the random pass emits both.
KEYS = ["allow", "deny_tool", "approval_tool", "allow_ports", "allow_private",
        "deny_method", "mode", "inspect_https", "foo"]

cases = [
    "",
    "mode = enforce\nallow = example.com\n",
    "mode = monitor\nallow = example.com\nallow_ports = 80\n",
    "deny_tool = *\n",
    "approval_tool = shell*\n",
    "allow = *.example.com\n",
    "allow = " + "a" * 1000 + "\n",
    "deny_tool = " + "x" * 100 + "\n",
    "unknown_key = value\n",
    "allow = example.com\nallow = example.com\n",
    "allow = .\n",
    "allow_ports = 99999\n",
    "allow_ports = -1\n",
    "allow = \n",
    "mode = bogus\n",
    "no separator here\n",
    "= value\n",
    "allow = exa mple.com\n",
    "deny_method = GET, POST\n",
    "allow_private = 127.0.0.1\n",
]

random.seed(1)
for _ in range(200):
    lines = []
    for _ in range(random.randint(0, 8)):
        key = random.choice(KEYS)
        val = "".join(random.choice(string.printable) for _ in range(random.randint(0, 40)))
        sep = " = " if random.random() < 0.85 else random.choice([" ", "\t", ""])
        lines.append(f"{key}{sep}{val}")
    cases.append("\n".join(lines) + "\n")

failures = 0
with tempfile.TemporaryDirectory() as tmp:
    good = os.path.join(tmp, "good.conf")
    with open(good, "w") as f:
        f.write("mode = enforce\nallow = example.com\nallow_ports = 80\n")
    r = subprocess.run([BIN, "policy", "check", good], capture_output=True, text=True)
    if r.returncode != 0:
        print("positive control failed, corpus is not reaching the parser:")
        print(r.stdout[-400:], r.stderr[-400:])
        sys.exit(1)

    path = os.path.join(tmp, "fuzz.conf")
    for i, c in enumerate(cases):
        with open(path, "w") as f:
            f.write(c)
        r = subprocess.run([BIN, "policy", "check", path], capture_output=True, text=True)
        # 0 = accepted, 2 = rejected. A signal (negative) or anything else is a crash.
        if r.returncode not in (0, 2):
            print("CRASH on case", i, "exit", r.returncode)
            print(repr(c))
            failures += 1

if failures:
    sys.exit(1)
print("FUZZ POLICY: no crashes on", len(cases), "cases")
