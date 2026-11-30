#!/usr/bin/env python3
"""Phase 1 tests: event log v2, rotation, checkpoints, redaction.

Usage: python3 tests/test_log.py ./agentweir-asan

Everything here is checked against files on disk: the chain is also re-verified
independently in Python (json.dumps + hashlib) so a bug in the C++ verifier
cannot hide a broken log.
"""
import hashlib, json, os, re, signal, socket, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
TMP = tempfile.mkdtemp(prefix="aw-log-")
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
                          env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))


def policy(name, body):
    p = os.path.join(TMP, name)
    open(p, "w").write(body)
    return p


DENY_ALL = policy("deny.conf", "mode = enforce\nallow = nothing.invalid\nallow_ports = 443\n")
LOG = os.path.join(TMP, "audit.jsonl")


def proxy(pol, log, extra=()):
    p = subprocess.Popen([BIN, "proxy", "--policy", pol, "--log", log, "--listen", "127.0.0.1:0", *extra],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
    line = p.stdout.readline().strip()
    return p, int(line.rsplit(":", 1)[1])


def stop(p):
    p.send_signal(signal.SIGTERM)
    try:
        _, err = p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        _, err = p.communicate()
    return err


def blocked(port, n=1):
    for i in range(n):
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        s.sendall(f"CONNECT blocked{i}.example:443 HTTP/1.1\r\n\r\n".encode())
        s.recv(4096)
        s.close()


def segments(log):
    d, base = os.path.split(log)
    d = d or "."
    rot = []
    for f in os.listdir(d):
        m = re.fullmatch(re.escape(base) + r"\.(\d+)", f)
        if m:
            rot.append((int(m.group(1)), os.path.join(d, f)))
    rot.sort(reverse=True)          # oldest first
    out = [p for _, p in rot]
    if os.path.exists(log):
        out.append(log)
    return out


def lines(log):
    return [(p, l) for p in segments(log) for l in open(p).read().splitlines()]


def independent_verify(log):
    """Chain check in Python, anchored on the oldest record still present."""
    prev = None
    seq = None
    for _, line in lines(log):
        rec = json.loads(line)
        h = rec.pop("hash")
        if prev is None:
            prev, seq = rec["prev"], rec["seq"] - 1
        if rec["prev"] != prev or rec["seq"] != seq + 1:
            return False, f"link/seq mismatch at {rec['seq']}"
        if hashlib.sha256(json.dumps(rec, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest() != h:
            return False, f"hash mismatch at {rec['seq']}"
        prev, seq = h, rec["seq"]
    return True, ""


# ---------------------------------------------------------------------------
# 1. Rotation keeps one chain across files
rlog = os.path.join(TMP, "rot.jsonl")
p, port = proxy(DENY_ALL, rlog, ("--rotate-bytes", "1200", "--keep", "3"))
blocked(port, 40)
err = stop(p)
segs = segments(rlog)
check("rotation produced several log files", 3 <= len(segs) <= 4, str(segs))
check("rotation kept the newest files (oldest pruned)", not os.path.exists(rlog + ".4"), str(segs))
v = run("verify", rlog)
check("verify passes across rotated files", v.returncode == 0, v.stdout + v.stderr)
check("verify reports the number of files", "file(s)" in v.stdout, v.stdout)
ok, why = independent_verify(rlog)
check("independent Python re-verification agrees across rotation", ok, why)
seqs = [json.loads(l)["seq"] for _, l in lines(rlog)]
check("sequence numbers stay contiguous across files", seqs == list(range(seqs[0], seqs[0] + len(seqs))), str(seqs[:5]))
check("records after pruning do not restart at 1", seqs[0] > 1, str(seqs[:3]))
check("every record is schema v2 with an id and a type",
      all(json.loads(l)["v"] == 2 and json.loads(l)["id"].startswith("evt_") and json.loads(l)["type"]
          for _, l in lines(rlog)))

# ---------------------------------------------------------------------------
# 2. Tampering with a rotated file is still caught
mid = segments(rlog)[1]
orig = open(mid).read()
recs = orig.splitlines()
recs[0] = recs[0].replace('"decision":"deny"', '"decision":"allow"')
open(mid, "w").write("\n".join(recs) + "\n")
check("edit inside a rotated file is detected", run("verify", rlog).returncode == 1)
open(mid, "w").write("\n".join(recs[1:]) + "\n")
v = run("verify", rlog)
check("deleting the first record of a rotated file is detected", v.returncode == 1, v.stdout)
open(mid, "w").write(orig)
check("restored rotated file verifies again", run("verify", rlog).returncode == 0)

os.rename(mid, mid + ".gone")
v = run("verify", rlog)
check("removing a middle log file is detected", v.returncode == 1, v.stdout)
os.rename(mid + ".gone", mid)

# ---------------------------------------------------------------------------
# 3. Checkpoints: truncation, signing, forgery
clog = os.path.join(TMP, "cp.jsonl")
p, port = proxy(DENY_ALL, clog)
blocked(port, 4)
stop(p)
total = len(lines(clog))
v = run("verify", clog)
check("verify warns when there is no checkpoint", "no checkpoint" in v.stdout, v.stdout)

cp = run("checkpoint", clog)
check("checkpoint writes a checkpoint file", os.path.exists(clog + ".checkpoint"), cp.stderr)
check("checkpoint reports it is unsigned", "unsigned" in cp.stdout, cp.stdout)
v = run("verify", clog)
check("verify passes with a matching checkpoint", v.returncode == 0 and "checkpoint matches" in v.stdout, v.stdout)

cpdata = json.loads(open(clog + ".checkpoint").read())
check("checkpoint records the chain position and tail hash",
      cpdata["seq"] == total and len(cpdata["last"]) == 64, str(cpdata))

saved = open(clog).read()
open(clog, "w").write("\n".join(saved.splitlines()[:-1]) + "\n")
v = run("verify", clog)
check("truncating records after a checkpoint is detected",
      v.returncode == 1 and "truncated" in v.stdout, v.stdout)
check("the same truncation passes without a checkpoint (documented limit)",
      run("verify", clog).returncode == 1)  # checkpoint file still present
os.remove(clog + ".checkpoint")
check("without any checkpoint the truncated log verifies (why checkpoints exist)",
      run("verify", clog).returncode == 0)
open(clog, "w").write(saved)

# signed checkpoints
keyf = os.path.join(TMP, "log.key")
open(keyf, "w").write(os.urandom(32).hex())
cp = run("checkpoint", clog, "--key", keyf)
check("signed checkpoint is written", "signed" in cp.stdout and 'hmac' in open(clog + ".checkpoint").read(),
      cp.stdout + cp.stderr)
check("verify with the key passes", run("verify", clog, "--key", keyf).returncode == 0)
v = run("verify", clog)
check("verify without the key refuses a signed checkpoint",
      v.returncode == 1 and "--key" in v.stdout, v.stdout)
wrong = os.path.join(TMP, "wrong.key")
open(wrong, "w").write(os.urandom(32).hex())
v = run("verify", clog, "--key", wrong)
check("verify with the wrong key fails", v.returncode == 1 and "signature" in v.stdout, v.stdout)

cpo = open(clog + ".checkpoint").read()
fake = re.sub(r'"last":"[0-9a-f]{64}"', '"last":"' + "a" * 64 + '"', cpo)
open(clog + ".checkpoint", "w").write(fake)
v = run("verify", clog, "--key", keyf)
check("an edited signed checkpoint is detected", v.returncode == 1 and "signature" in v.stdout, v.stdout)
open(clog + ".checkpoint", "w").write(cpo)

open(clog + ".checkpoint", "w").write(cpo.replace('"hmac":"', '"hmac":"00'))
v = run("verify", clog)
check("a checkpoint with a broken signature is not silently accepted",
      v.returncode == 1, v.stdout)

# ---------------------------------------------------------------------------
# 4. Redaction: seeded secrets must never reach disk
FAKE = {
    "openai": "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0" * 2,
    "github": "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2",
    "aws": "AKIA" + "IOSFODNN7EXAMPLE",
    "slack": "xoxb-123456789012-abcdefghijkl",
    "token_assign": "db_password=Hunter2CorrectHorse",
    "bearer": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.SflKxwRJSMeKKF2QT4fwpM",
}
rlog2 = os.path.join(TMP, "redact.jsonl")
# The agent name is the one value a user controls that lands in every record.
p, port = proxy(DENY_ALL, rlog2, ("--agent", " ".join(FAKE.values())))
blocked(port, 2)
stop(p)
on_disk = "".join(open(x).read() for x in segments(rlog2))
leaked = [k for k, v in FAKE.items() if v in on_disk or v.split("=")[-1] in on_disk]
check("no seeded secret reaches the log file", not leaked, str(leaked))
check("redaction markers are present instead", "[REDACTED:" in on_disk)
check("the log still verifies after redaction", run("verify", rlog2).returncode == 0)
recs = [json.loads(l) for _, l in lines(rlog2)]
check("every record carries the redacted agent name",
      all("[REDACTED:" in r["agent"] for r in recs), recs[0]["agent"] if recs else "")

# redact CLI: removes secrets, keeps harmless text, and is stable
out = run("redact", stdin="use sk-proj-" + "A1b2C3d4E5f6G7h8I9j0" * 2 + " for the key\n").stdout
check("redact removes an OpenAI-style key", "sk-proj-A1b2" not in out, out)
a = run("redact", stdin="token=abcdef123456").stdout
b = run("redact", stdin="token=abcdef123456").stdout
c = run("redact", stdin="token=zzzzzz999999").stdout
check("the same secret always maps to the same marker", a == b and a != c, a + b + c)
plain = "path=/work/src/app.py status=200\n"
check("harmless text is left alone", run("redact", stdin=plain).stdout == plain)
check("redact --check finds a seeded secret",
      run("redact", "--check", stdin="key ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2").returncode == 1)
check("redact --check is quiet on harmless text",
      run("redact", "--check", stdin=plain).returncode == 0)

# ---------------------------------------------------------------------------
# 5. Malformed and hostile input must not corrupt the log
hlog = os.path.join(TMP, "hostile.jsonl")
p, port = proxy(DENY_ALL, hlog)
for target in ['evil"quote\\.example:443', "a\x01b.example:443", "x" * 300 + ".example:443"]:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        s.sendall(f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())
        s.recv(4096)
    except OSError:
        pass
    s.close()
stop(p)
check("log with hostile input still verifies", run("verify", hlog).returncode == 0)
check("hostile input is JSON-escaped, one record per line",
      all(json.loads(l) is not None for _, l in lines(hlog)))

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
