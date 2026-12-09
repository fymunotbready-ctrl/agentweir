#!/usr/bin/env python3
"""Tests for `agentweir evidence` and its offline-verifiable bundle.

The point of the bundle is that somebody without agentweir can check the log,
so these tests do exactly that: extract the archive and run only `python3`.
"""
import hashlib
import json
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


NODE = shutil.which("node")


def verify_js_in(directory, *extra):
    """Run the bundle's Node verifier, which must agree with verify.py."""
    return run([NODE, "verify.js", *extra], cwd=directory)


def count_from(text, *prefixes):
    for prefix in prefixes:
        m = re.search(prefix + r"[^\d]*(\d+) records", text)
        if m:
            return int(m.group(1))
    return None


GENESIS = "0" * 64


def chain_record(seq, prev, ts, type_, decision="allow", host="", port=443, reason="",
                 agent="fixture", data=None):
    """One log line hashed exactly the way the C++ writer hashes it."""
    import json
    fields = ['"v":2', '"seq":%d' % seq, '"id":"evt_%d"' % seq,
              '"ts":"%s"' % ts, '"session":"retention"', '"agent":"%s"' % agent,
              '"type":"%s"' % type_, '"layer":"net"',
              '"confidence":"enforced"', '"decision":"%s"' % decision,
              '"reason":"%s"' % reason]
    if host:
        fields += ['"conn":1', '"host":"%s"' % host, '"port":%d' % port,
                   '"method":"CONNECT"']
    if data is not None:
        fields.append('"data":%s' % json.dumps(data, separators=(",", ":")))
    body = "{" + ",".join(fields) + ',"prev":"' + prev + '"}'
    h = hashlib.sha256(body.encode()).hexdigest()
    return body[:-1] + ',"hash":"' + h + '"}'


def make_dated_log(path):
    """A verified chain spanning three days, so date filters can be checked."""
    import json
    specs = [
        ("2026-12-01T23:59:59Z", dict(host="dec-one.example")),
        ("2026-12-02T00:00:00Z", dict(host="dec-two.example", decision="deny",
                                      reason="not on the allowlist")),
        ("2026-12-02T12:00:00Z", dict(host="dec-two-b.example")),
        ("2026-12-03T08:00:00Z", dict(host="dec-three.example", decision="deny",
                                      reason="not on the allowlist")),
        ("2026-12-03T09:30:00Z", dict(host="dec-three-b.example")),
    ]
    prev, lines = GENESIS, []
    for i, (ts, kw) in enumerate(specs, 1):
        line = chain_record(i, prev, ts, "net.connect", **kw)
        lines.append(line)
        prev = json.loads(line)["hash"]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    return len(specs)


def report_records(html):
    """(shown, total-in-log) from the report's Records line."""
    m = re.search(r"Records:</strong>\s*(\d+)(?:\s*\(of\s*(\d+) in log)?", html)
    if not m:
        return None, None
    return int(m.group(1)), int(m.group(2)) if m.group(2) else None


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

    # --- retention/export: --from/--to scope the report -------------------
    dated = os.path.join(d, "dated.jsonl")
    total = make_dated_log(dated)
    r = run([BIN, "verify", dated])
    check("the dated fixture is a real chain", r.returncode == 0, r.stdout + r.stderr)

    one_day = os.path.join(d, "one-day.html")
    r = run([BIN, "evidence", dated, "--from", "2026-12-02", "--to", "2026-12-02",
             "--out", one_day])
    html = open(one_day).read() if os.path.exists(one_day) else ""
    check("a one-day range exits 0", r.returncode == 0, r.stderr)
    check("the one-day range keeps that day's records", report_records(html) == (2, total),
          str(report_records(html)))
    check("the report says it was filtered", "filtered by date range" in html)
    check("the report names the requested period",
          'Period filter:</strong> 2026-12-02 to 2026-12-02' in html, html[:600])
    check("the report period is the filtered day",
          "2026-12-02T00:00:00Z to 2026-12-02T12:00:00Z" in html)
    check("records before the range are gone", "dec-one.example" not in html)
    check("records after the range are gone", "dec-three" not in html)
    check("the in-range host is still there", "dec-two.example" in html)
    check("only the in-range block is listed", "dec-two.example" in html and
          'not on the allowlist' in html)

    from_only = os.path.join(d, "from-only.html")
    r = run([BIN, "evidence", dated, "--from", "2026-12-03", "--out", from_only])
    html = open(from_only).read() if os.path.exists(from_only) else ""
    check("--from alone is an open-ended range", report_records(html) == (2, total),
          str(report_records(html)))
    check("--from drops earlier days", "dec-two" not in html and "dec-three" in html)

    to_only = os.path.join(d, "to-only.html")
    r = run([BIN, "evidence", dated, "--to", "2026-12-01", "--out", to_only])
    html = open(to_only).read() if os.path.exists(to_only) else ""
    check("--to alone is an open-ended range", report_records(html) == (1, total),
          str(report_records(html)))
    check("--to drops later days", "dec-one.example" in html and "dec-two" not in html)

    precise = os.path.join(d, "precise.html")
    r = run([BIN, "evidence", dated, "--from", "2026-12-02T00:00:01Z",
             "--to", "2026-12-02T11:59:59Z", "--out", precise])
    html = open(precise).read() if os.path.exists(precise) else ""
    check("full timestamps filter inside a day", report_records(html) == (0, total),
          str(report_records(html)))

    edges = os.path.join(d, "edges.html")
    r = run([BIN, "evidence", dated, "--from", "2026-12-02T00:00:00Z",
             "--to", "2026-12-02T12:00:00Z", "--out", edges])
    html = open(edges).read() if os.path.exists(edges) else ""
    check("both range bounds are inclusive", report_records(html) == (2, total),
          str(report_records(html)))

    empty = os.path.join(d, "empty.html")
    r = run([BIN, "evidence", dated, "--from", "2027-01-01", "--out", empty])
    html = open(empty).read() if os.path.exists(empty) else ""
    check("a range with no records is reported honestly", report_records(html) == (0, total),
          str(report_records(html)))
    check("the empty range still says how big the log is", "of %d in log" % total in html)
    check("the empty range lists no hosts", "dec-" not in html)

    exp_zip = os.path.join(d, "export.zip")
    exp_html = os.path.join(d, "export.html")
    r = run([BIN, "export", dated, "--from", "2026-12-02", "--to", "2026-12-02",
             "--out", exp_html, "--bundle", exp_zip])
    check("export exits 0", r.returncode == 0, r.stderr)
    check("export writes the html report", os.path.exists(exp_html))
    check("export writes the zip", os.path.exists(exp_zip))
    exp_names = extract(exp_zip, os.path.join(d, "exportout")) if os.path.exists(exp_zip) else []
    exp_dir = os.path.join(d, "exportout")
    base = os.path.basename(dated)
    inner_report = os.path.basename(exp_html)
    check("the export zip has the report and the log",
          base in exp_names and inner_report in exp_names, str(exp_names))
    inner = ""
    if os.path.exists(os.path.join(exp_dir, inner_report)):
        inner = open(os.path.join(exp_dir, inner_report)).read()
    check("the bundled report is the scoped one", report_records(inner) == (2, total),
          str(report_records(inner)))
    r = verify_in(exp_dir, base)
    check("the export bundle still carries the whole verified log",
          count_from(r.stdout, "UNVERIFIABLE:") == total, r.stdout + r.stderr)

    # --- retention: prune the oldest records, dry-run first ---------------
    cutoff = "2026-12-02"
    dry_path = os.path.join(d, "retained.jsonl")
    dry = run([BIN, "retain", dated, "--before", cutoff, "--out", dry_path, "--dry-run"])
    dryout = dry.stdout + dry.stderr
    check("retention dry-run exits 0", dry.returncode == 0, dryout)
    check("dry-run reports what it would keep", "keep:     4 records (seq 2..5)" in dryout, dryout)
    check("dry-run reports what it would prune", "prune:    1 record (seq 1..1)" in dryout, dryout)
    check("dry-run says nothing was written", "dry run: nothing written" in dryout, dryout)
    check("dry-run creates no file", not os.path.exists(dry_path))
    check("dry-run leaves the source log alone",
          len([l for l in open(dated).read().splitlines() if l]) == total)
    r = run([BIN, "retain", dated, "--before", cutoff])
    check("a write without --out is refused", r.returncode == 2 and "--out" in r.stderr,
          f"exit {r.returncode}: {r.stderr}")

    retained = os.path.join(d, "retained.jsonl")
    r = run([BIN, "retain", dated, "--before", cutoff, "--out", retained])
    rout = r.stdout + r.stderr
    check("retain exits 0", r.returncode == 0, rout)
    check("retain writes the trimmed log", os.path.exists(retained), rout)
    rlines = [l for l in open(retained).read().splitlines() if l] if os.path.exists(retained) else []
    check("retain keeps only the window", len(rlines) == 4, str(len(rlines)))
    check("retain drops the old record", "dec-one.example" not in "\n".join(rlines))
    check("retain keeps the in-window records",
          "dec-two.example" in "\n".join(rlines) and "dec-three.example" in "\n".join(rlines))
    check("retain keeps the original sequence numbers",
          bool(rlines) and json.loads(rlines[0])["seq"] == 2 and json.loads(rlines[-1])["seq"] == 5,
          str([json.loads(l)["seq"] for l in rlines]))
    orig_head = json.loads(open(dated).read().splitlines()[0])
    check("the retained head anchors on the pruned record",
          bool(rlines) and json.loads(rlines[0])["prev"] == orig_head["hash"],
          (rlines[0] if rlines else ""))
    check("the source log is unchanged",
          len([l for l in open(dated).read().splitlines() if l]) == total)
    check("the plan names the kept and pruned spans",
          "seq 2..5" in rout and "seq 1..1" in rout, rout)

    r = run([BIN, "verify", retained])
    check("the retained chain verifies", r.returncode == 0, r.stdout + r.stderr)
    check("the retained chain reports 4 records", "OK: 4 records" in r.stdout, r.stdout)

    ret_zip = os.path.join(d, "retained.zip")
    r = run([BIN, "evidence", retained, "--bundle", ret_zip])
    check("a bundle can be made from the retained log", r.returncode == 0, r.stderr)
    ret_dir = os.path.join(d, "retainedout")
    if os.path.exists(ret_zip):
        extract(ret_zip, ret_dir)
    r = verify_in(ret_dir, "retained.jsonl")
    check("the shipped verifier reads the pruned chain",
          count_from(r.stdout, "UNVERIFIABLE:") == 4, r.stdout + r.stderr)
    check("the pruned chain is reported as self-consistent",
          "chain is self-consistent" in r.stdout, r.stdout)

    whole = os.path.join(d, "whole.jsonl")
    r = run([BIN, "retain", dated, "--before", "2026-12-01", "--out", whole])
    check("a cutoff before every record prunes nothing",
          "prune:    none" in (r.stdout + r.stderr), r.stdout + r.stderr)
    check("a cutoff before every record keeps all records",
          os.path.exists(whole) and len([l for l in open(whole).read().splitlines() if l]) == total)

    ts_ret = os.path.join(d, "ts-retained.jsonl")
    r = run([BIN, "retain", dated, "--before", "2026-12-02T00:00:01Z", "--out", ts_ret])
    check("a full-timestamp cutoff is exact",
          os.path.exists(ts_ret) and len([l for l in open(ts_ret).read().splitlines() if l]) == 3,
          r.stdout + r.stderr)

    empty_ret = os.path.join(d, "empty-retain.jsonl")
    r = run([BIN, "retain", dated, "--before", "2027-01-01", "--out", empty_ret])
    check("a cutoff past the end is refused",
          r.returncode != 0 and not os.path.exists(empty_ret),
          f"exit {r.returncode}: {r.stdout}{r.stderr}")
    check("the refusal says why", "leaves no records" in (r.stdout + r.stderr), r.stderr)

    r = run([BIN, "retain", dated, "--before", cutoff, "--out", dated])
    check("retention refuses to overwrite the source log", r.returncode == 2, r.stderr)
    check("the source log still verifies after the refusal",
          run([BIN, "verify", dated]).returncode == 0)

    bad_ret_src = os.path.join(d, "bad-ret-src.jsonl")
    open(bad_ret_src, "wb").write(
        open(dated, "rb").read().replace(b"dec-two.example", b"dec-twoXexample", 1))
    bad_ret_out = os.path.join(d, "bad-ret.jsonl")
    r = run([BIN, "retain", bad_ret_src, "--before", cutoff, "--out", bad_ret_out])
    check("retention refuses a tampered log",
          r.returncode == 1 and not os.path.exists(bad_ret_out),
          f"exit {r.returncode}: {r.stdout}{r.stderr}")

    # --- bundle without a checkpoint --------------------------------------
    bundle = os.path.join(d, "bundle.zip")
    r = run([BIN, "evidence", audit, "--out", out, "--bundle", bundle])
    check("bundle exits 0", r.returncode == 0, r.stderr)
    check("bundle file written", os.path.exists(bundle))
    names = []
    if os.path.exists(bundle):
        names = extract(bundle, os.path.join(d, "plain"))
    check("bundle has verify.py", "verify.py" in names, str(names))
    check("bundle has verify.js", "verify.js" in names, str(names))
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

    with open(os.path.join(REPO, "tools", "verify_bundle.js")) as f:
        canonical_js = f.read()
    shipped_js = ""
    if os.path.exists(os.path.join(d, "plain", "verify.js")):
        with open(os.path.join(d, "plain", "verify.js")) as f:
            shipped_js = f.read()
    check("shipped Node verifier matches tools/verify_bundle.js", shipped_js == canonical_js,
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

    # --- the Node verifier applies the same rules as verify.py ------------
    check("node is available for the Node verifier tests", NODE is not None, "install node")
    if NODE:
        # A good bundle: the checkpointed one, so the Node reader gets a pass.
        rj = verify_js_in(cpout)
        rp = verify_in(cpout)
        check("node: a good bundle exits 0", rj.returncode == 0, rj.stdout + rj.stderr)
        check("node: a good bundle says the checkpoint matched",
              "checkpoint at record" in rj.stdout, rj.stdout)
        check("node: a good bundle reports the same record count as python",
              count_from(rj.stdout, "OK:") == count_from(rp.stdout, "OK:"),
              f"node={rj.stdout} python={rp.stdout}")
        mj = re.search(r"chain head[^:]*: ([0-9a-f]{64})", rj.stdout)
        mp = re.search(r"chain head[^:]*: ([0-9a-f]{64})", rp.stdout)
        check("node: a good bundle reports the same chain head as python",
              bool(mj) and bool(mp) and mj.group(1) == mp.group(1),
              f"node={rj.stdout} python={rp.stdout}")

        # A tampered bundle: one byte changed inside a record.
        rj = verify_js_in(tampered)
        rp = verify_in(tampered)
        both = rj.stdout + rj.stderr
        check("node: a tampered bundle exits 1", rj.returncode == 1,
              f"exit {rj.returncode}: {both}")
        check("node: a tampered bundle names the hash mismatch", "hash mismatch" in both, both)
        check("node: a tampered bundle names the record",
              re.search(r"record \d+", both) is not None, both)
        check("node: tamper exit code agrees with python",
              rj.returncode == rp.returncode, f"node={rj.returncode} python={rp.returncode}")

        # A missing checkpoint: unproven, not a pass.
        rj = verify_js_in(plain)
        rp = verify_in(plain)
        check("node: no checkpoint exits 3", rj.returncode == 3,
              f"exit {rj.returncode}: {rj.stdout}{rj.stderr}")
        check("node: no checkpoint is reported as unverifiable", "UNVERIFIABLE" in rj.stdout,
              rj.stdout)
        check("node: no checkpoint reports the same count as python",
              count_from(rj.stdout, "UNVERIFIABLE:") == count_from(rp.stdout, "UNVERIFIABLE:"),
              f"node={rj.stdout} python={rp.stdout}")

        # Truncation behind a checkpoint is caught by both.
        rj = verify_js_in(trunc)
        check("node: truncation exits 1", rj.returncode == 1, rj.stdout + rj.stderr)
        check("node: truncation is named", "truncat" in (rj.stdout + rj.stderr).lower(),
              rj.stdout + rj.stderr)

        # A signed checkpoint needs the key, and the signature is checked.
        rj = verify_js_in(sout)
        check("node: signed checkpoint without the key exits 1", rj.returncode == 1,
              f"exit {rj.returncode}: {rj.stdout}{rj.stderr}")
        check("node: the message names --key", "--key" in (rj.stdout + rj.stderr),
              rj.stdout + rj.stderr)
        rj = verify_js_in(sout, "audit.jsonl", "--key", key)
        check("node: signed checkpoint verifies with the key", rj.returncode == 0,
              rj.stdout + rj.stderr)
        rj = verify_js_in(bad_cp, "audit.jsonl", "--key", key)
        check("node: edited checkpoint fails with the key", rj.returncode == 1,
              f"exit {rj.returncode}: {rj.stdout}{rj.stderr}")

        # Rotated segments are walked in order, as verify.py does.
        rj = verify_js_in(rout)
        check("node: the log is named when the default is absent",
              "rot.jsonl" in (rj.stdout + rj.stderr), rj.stdout + rj.stderr)
        rj = verify_js_in(rout, "rot.jsonl")
        rp = verify_in(rout, "rot.jsonl")
        check("node: rotated segments verify", rj.returncode == 0, rj.stdout + rj.stderr)
        check("node: rotated count agrees with python",
              count_from(rj.stdout, "OK:") == count_from(rp.stdout, "OK:"),
              f"node={rj.stdout} python={rp.stdout}")

        # Usage errors are 2, and a missing file gets the same hint.
        rj = verify_js_in(cpout, "nope.jsonl")
        check("node: a missing log exits 2", rj.returncode == 2,
              f"exit {rj.returncode}: {rj.stdout}{rj.stderr}")
        check("node: help exits 0", verify_js_in(cpout, "--help").returncode == 0)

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
