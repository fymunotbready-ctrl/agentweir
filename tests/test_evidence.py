#!/usr/bin/env python3
"""Tests for `agentweir evidence` and its offline-verifiable bundle.

The point of the bundle is that somebody without agentweir can check the log,
so these tests do exactly that: extract the archive and run only `python3`.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
PY = sys.executable
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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


def run(args, cwd=None, stdin=None, timeout=180):
    return subprocess.run(args, cwd=cwd, input=stdin, capture_output=True,
                          text=True, env=ENV, timeout=timeout)


def extract(zip_path, dest):
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()
        z.extractall(dest)
    return names


def verify_in(directory, *extra):
    """Run the bundle's own verifier, the way a third party would."""
    return run([PY, "verify.py", *extra], cwd=directory)


def count_from(text, *prefixes):
    for prefix in prefixes:
        m = re.search(prefix + r"[^\d]*(\d+) records", text)
        if m:
            return int(m.group(1))
    return None


def make_demo_log():
    scratch = tempfile.mkdtemp(prefix="aw-dem-")
    r = run([BIN, "demo"], cwd=scratch)
    out = r.stdout + r.stderr
    for line in out.splitlines():
        if "scratch dir kept at" in line:
            path = line.split("scratch dir kept at:")[-1].strip()
            cand = os.path.join(path, "audit.jsonl")
            if os.path.exists(cand):
                return cand
    for root, _, files in os.walk(tempfile.gettempdir()):
        for fn in files:
            if fn == "audit.jsonl" and "agentweir-demo" in root:
                return os.path.join(root, fn)
    return None


def main():
    d = tempfile.mkdtemp(prefix="aw-ev-")
    audit = make_demo_log()
    check("demo log exists", audit is not None)
    if not audit:
        print(f"\n{passed} passed, {failed} failed")
        sys.exit(1)

    # --- report, unchanged behaviour -------------------------------------
    out = os.path.join(d, "report.html")
    r = run([BIN, "evidence", audit, "--out", out])
    html = open(out).read() if os.path.exists(out) else ""
    check("evidence exits 0", r.returncode == 0, r.stderr)
    check("VALID badge", "Chain verification: VALID" in html)
    check("hosts section", "Hosts contacted" in html)
    check("blocked section", "Blocked attempts" in html)
    check("limitations section", "Limitations (auto-generated)" in html)
    check("print CSS", "@media print" in html)

    # --- bundle without a checkpoint --------------------------------------
    bundle = os.path.join(d, "bundle.zip")
    r = run([BIN, "evidence", audit, "--out", out, "--bundle", bundle])
    check("bundle exits 0", r.returncode == 0, r.stderr)
    check("bundle file written", os.path.exists(bundle))
    names = []
    if os.path.exists(bundle):
        names = extract(bundle, os.path.join(d, "plain"))
    check("bundle has verify.py", "verify.py" in names, str(names))
    check("bundle has README.md", "README.md" in names, str(names))
    check("bundle has the log", "audit.jsonl" in names, str(names))
    check("bundle has the report", "report.html" in names, str(names))
    check("bundle is a readable zip", len(names) > 0)

    with open(os.path.join(REPO, "tools", "verify_bundle.py")) as f:
        canonical = f.read()
    shipped = ""
    if os.path.exists(os.path.join(d, "plain", "verify.py")):
        with open(os.path.join(d, "plain", "verify.py")) as f:
            shipped = f.read()
    check("shipped verifier matches tools/verify_bundle.py", shipped == canonical,
          "run python3 scripts/embed_verifier.py")

    plain = os.path.join(d, "plain")
    r = verify_in(plain)
    check("verifier runs with no agentweir and no network", r.returncode == 3,
          f"exit {r.returncode}: {r.stdout}{r.stderr}")
    check("no checkpoint is reported as unverifiable", "UNVERIFIABLE" in r.stdout, r.stdout)
    check("verifier prints the record count", "records" in r.stdout, r.stdout)
    check("verifier prints the chain head", "chain head" in r.stdout, r.stdout)

    nv = run([BIN, "verify", audit])
    check("verifier count agrees with agentweir verify",
          count_from(r.stdout, "UNVERIFIABLE:")
          == count_from(nv.stdout, "OK:"),
          f"verifier={r.stdout} agentweir={nv.stdout}")
    m = re.search(r"chain head[^:]*: ([0-9a-f]{64})", r.stdout)
    check("verifier chain head agrees with agentweir verify",
          bool(m) and m.group(1) in nv.stdout, f"{r.stdout} / {nv.stdout}")

    # --- one byte edited inside the extracted bundle ----------------------
    tampered = os.path.join(d, "tampered")
    shutil.copytree(plain, tampered)
    path = os.path.join(tampered, "audit.jsonl")
    raw = open(path, "rb").read()
    check("fixture contains the host name to edit", b"example.com" in raw)
    open(path, "wb").write(raw.replace(b"example.com", b"exampleXcom", 1))
    r = verify_in(tampered)
    check("one-byte edit exits non-zero", r.returncode == 1, f"exit {r.returncode}")
    check("one-byte edit names the failure", "hash mismatch" in (r.stdout + r.stderr),
          r.stdout + r.stderr)
    check("one-byte edit names the record", re.search(r"record \d+", r.stdout + r.stderr) is not None,
          r.stdout + r.stderr)

    # --- checkpoint makes truncation detectable ---------------------------
    cdir = os.path.join(d, "cp")
    os.makedirs(cdir)
    cp_log = os.path.join(cdir, "audit.jsonl")
    shutil.copyfile(audit, cp_log)
    r = run([BIN, "checkpoint", cp_log])
    check("unsigned checkpoint written", r.returncode == 0 and os.path.exists(cp_log + ".checkpoint"),
          r.stderr)
    cp_zip = os.path.join(d, "cp.zip")
    r = run([BIN, "evidence", cp_log, "--bundle", cp_zip])
    check("bundle with checkpoint exits 0", r.returncode == 0, r.stderr)
    names = extract(cp_zip, os.path.join(d, "cpout"))
    check("bundle carries the checkpoint", "audit.jsonl.checkpoint" in names, str(names))
    cpout = os.path.join(d, "cpout")
    r = verify_in(cpout)
    check("checkpointed bundle verifies", r.returncode == 0, r.stdout + r.stderr)
    check("verifier says the checkpoint matched", "checkpoint at record" in r.stdout, r.stdout)

    trunc = os.path.join(d, "trunc")
    shutil.copytree(cpout, trunc)
    tpath = os.path.join(trunc, "audit.jsonl")
    lines = open(tpath, "rb").read().split(b"\n")
    lines = [ln for ln in lines if ln]
    open(tpath, "wb").write(b"\n".join(lines[:-1]) + b"\n")
    r = verify_in(trunc)
    check("truncation exits non-zero", r.returncode == 1, f"exit {r.returncode}")
    check("truncation is named", "truncat" in (r.stdout + r.stderr).lower(), r.stdout + r.stderr)

    # --- signed checkpoint: the key is not in the bundle ------------------
    sdir = os.path.join(d, "signed")
    os.makedirs(sdir)
    s_log = os.path.join(sdir, "audit.jsonl")
    shutil.copyfile(audit, s_log)
    key = os.path.join(sdir, "key.txt")
    open(key, "wb").write(bytes(range(32)))
    r = run([BIN, "checkpoint", s_log, "--key", key])
    check("signed checkpoint written", r.returncode == 0, r.stderr)
    r = run([BIN, "verify", s_log, "--key", key])
    check("agentweir verifies the signed checkpoint", r.returncode == 0, r.stdout)
    s_zip = os.path.join(d, "signed.zip")
    r = run([BIN, "evidence", s_log, "--bundle", s_zip])
    check("bundle with signed checkpoint exits 0", r.returncode == 0, r.stderr)
    extract(s_zip, os.path.join(d, "signedout"))
    sout = os.path.join(d, "signedout")
    with open(os.path.join(sout, "README.md")) as f:
        readme = f.read()
    check("README tells the reader a key is needed", "key" in readme.lower(), readme[:400])
    check("bundle does not contain the key", "key.txt" not in os.listdir(sout), str(os.listdir(sout)))
    r = verify_in(sout)
    check("signed checkpoint without the key exits non-zero", r.returncode == 1,
          f"exit {r.returncode}: {r.stdout}{r.stderr}")
    check("unsigned-check message names --key", "--key" in (r.stdout + r.stderr), r.stdout + r.stderr)
    r = verify_in(sout, "audit.jsonl", "--key", key)
    check("signed checkpoint verifies with the key", r.returncode == 0, r.stdout + r.stderr)

    bad_cp = os.path.join(d, "badcp")
    shutil.copytree(sout, bad_cp)
    cpath = os.path.join(bad_cp, "audit.jsonl.checkpoint")
    text = open(cpath).read()
    edited = re.sub(r'"hmac":"[0-9a-f]', '"hmac":"0' if '"hmac":"0' not in text else '"hmac":"1', text, count=1)
    open(cpath, "w").write(edited)
    r = verify_in(bad_cp, "audit.jsonl", "--key", key)
    check("edited checkpoint fails with the key", r.returncode == 1, f"exit {r.returncode}")

    # --- rotated segments are walked in order ----------------------------
    rdir = os.path.join(d, "rot")
    os.makedirs(rdir)
    rlog = os.path.join(rdir, "rot.jsonl")
    event = '{"type":"note","reason":"rotation test record with some filler text in it"}\n'
    for _ in range(14):
        r = run([BIN, "emit", "--log", rlog, "--rotate-bytes", "700"], stdin=event)
        if r.returncode != 0:
            break
    segs = [f for f in os.listdir(rdir) if f.startswith("rot.jsonl")]
    check("rotation produced several log files", len(segs) >= 2, str(segs))
    r = run([BIN, "checkpoint", rlog])
    check("checkpoint over a rotated chain", r.returncode == 0, r.stderr)
    rot_zip = os.path.join(d, "rot.zip")
    r = run([BIN, "evidence", rlog, "--bundle", rot_zip])
    check("bundle over a rotated chain exits 0", r.returncode == 0, r.stderr)
    names = extract(rot_zip, os.path.join(d, "rotout"))
    check("bundle carries every segment", sum(1 for n in names if n.startswith("rot.jsonl")) >= 2,
          str(names))
    rout = os.path.join(d, "rotout")
    r = verify_in(rout)
    check("verifier names the log when the default is absent",
          "rot.jsonl" in (r.stdout + r.stderr), r.stdout + r.stderr)
    r = verify_in(rout, "rot.jsonl")
    check("verifier walks rotated segments", r.returncode == 0, r.stdout + r.stderr)
    nv = run([BIN, "verify", rlog])
    check("rotated count agrees with agentweir verify",
          count_from(r.stdout, "OK:") == count_from(nv.stdout, "OK:"),
          f"verifier={r.stdout} agentweir={nv.stdout}")

    # --- a broken log produces no bundle ---------------------------------
    bad = os.path.join(d, "bad.jsonl")
    raw = open(audit, "rb").read().replace(b"example.com", b"exampleXcom", 1)
    open(bad, "wb").write(raw)
    badout = os.path.join(d, "bad.html")
    bad_zip = os.path.join(d, "bad.zip")
    r = run([BIN, "evidence", bad, "--out", badout, "--bundle", bad_zip])
    check("tampered log exits non-zero", r.returncode != 0)
    badhtml = open(badout).read() if os.path.exists(badout) else ""
    check("FAILED banner", "Chain verification: FAILED" in badhtml)
    check("no bundle is written for a broken log", not os.path.exists(bad_zip))

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
