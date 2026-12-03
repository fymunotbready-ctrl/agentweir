#!/usr/bin/env python3
import os, subprocess, sys, random, string

BIN = sys.argv[1] if len(sys.argv) > 1 else "./agentweir"

cases = [
    "",
    "allow\n",
    "deny_tool *\n",
    "allow example.com\nallow_ports 80\n",
    "mode enforce\nallow example.com\n",
    "allow " + "a" * 1000 + "\n",
    "deny_tool " + "x" * 100 + "\n",
    "approval_tool shell*\n",
    "unknown_key value\n",
    "allow example.com\nallow example.com\n",
]

# random
random.seed(1)
for _ in range(200):
    lines = []
    for _ in range(random.randint(0, 8)):
        key = random.choice(["allow","deny_tool","approval_tool","allow_ports","mode","foo"])
        val = "".join(random.choice(string.printable) for _ in range(random.randint(0, 40)))
        lines.append(f"{key} {val}")
    cases.append("\n".join(lines) + "\n")

tmp = "/tmp/fuzz_policy.yaml"
for i, c in enumerate(cases):
    with open(tmp, "w") as f:
        f.write(c)
    # run policy check if exists; otherwise just load via audit? Use `agentweir policy check`
    r = subprocess.run([BIN, "policy", "check", tmp], capture_output=True, text=True)
    # must not crash (segfault => returncode negative)
    if r.returncode < 0:
        print("CRASH on case", i, r.returncode)
        print(c)
        sys.exit(1)
print("FUZZ POLICY: no crashes on", len(cases), "cases")