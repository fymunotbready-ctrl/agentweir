"""Simple benchmark: runs the stress test and reports throughput.

Usage: python3 tests/bench.py ./agentweir
"""
import os, subprocess, sys, time

binpath = sys.argv[1] if len(sys.argv) > 1 else "./agentweir"
t0 = time.time()
r = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "stress.py"), binpath],
                   capture_output=True, text=True)
dt = time.time() - t0
print(r.stdout.strip())
print(r.stderr.strip()[-400:])
print(f"elapsed: {dt:.2f}s")
sys.exit(r.returncode)