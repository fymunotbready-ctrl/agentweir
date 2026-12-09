import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "./agentweir"

passed = 0
failed = 0


def run(args):
    return subprocess.run([BIN] + args, capture_output=True, text=True)


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name, str(detail)[:800])


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def load(path):
    with open(path) as f:
        return json.load(f)


def canonical(b):
    """The exact line `agentweir licence issue` writes."""
    return json.dumps(b, separators=(",", ":")) + "\n"


def main():
    d = tempfile.mkdtemp(prefix="agentweir-licence-")
    today = datetime.date.today()
    expires = (today + datetime.timedelta(days=365)).isoformat()
    after = (today + datetime.timedelta(days=366)).isoformat()
    try:
        # -- key generation ----------------------------------------------------
        k1 = os.path.join(d, "k1.key")
        k2 = os.path.join(d, "k2.key")
        r = run(["licence", "keygen", "--out", k1])
        ok("licence keygen exits 0", r.returncode == 0, r.stderr)
        m = re.search(r"public key: ([0-9a-f]{64})", r.stdout)
        ok("licence keygen prints a 32-byte public key", bool(m), r.stdout)
        pub1_text = m.group(1) if m else ""
        pub1 = os.path.join(d, "pub1.hex")
        write(pub1, pub1_text + "\n")
        st = os.stat(k1)
        ok("licence key file is 0600", (st.st_mode & 0o777) == 0o600, oct(st.st_mode))
        r = run(["licence", "keygen", "--out", k2])
        pub2 = os.path.join(d, "pub2.hex")
        write(pub2, re.search(r"public key: ([0-9a-f]{64})", r.stdout).group(1) + "\n")
        ok("two licence keygens give different keys", open(pub1).read() != open(pub2).read())
        r = run(["licence", "keygen", "--bogus"])
        ok("keygen refuses an unknown option", r.returncode == 2 and "usage" in r.stderr, r.stderr)

        # -- issue --------------------------------------------------------------
        lic = os.path.join(d, "licence.json")
        r = run(["licence", "issue", "--key", k1, "--to", "Example Bank Ltd", "--expires", expires,
                 "--out", lic])
        ok("issue exits 0 and writes the licence", r.returncode == 0 and os.path.exists(lic), r.stderr)
        ok("issue prints a 16-hex id", re.search(r"id: ([0-9a-f]{16})\b", r.stdout) is not None, r.stdout)
        ok("issue prints the licensee and expiry",
           "Example Bank Ltd" in r.stdout and expires in r.stdout, r.stdout)
        b = load(lic)
        ok("licence is one canonical JSON line with a trailing newline",
           open(lic).read() == canonical(b), open(lic).read()[:200])
        ok("licence carries kind, id, to, expires, alg, pub and sig",
           b["kind"] == "agentweir-licence" and len(b["id"]) == 16 and b["to"] == "Example Bank Ltd"
           and b["expires"] == expires and b["alg"] == "ed25519"
           and len(b["pub"]) == 64 and len(b["sig"]) == 128, b)
        ok("licence signature names the same public key as the key file",
           b["pub"] == pub1_text, b.get("pub"))

        r = run(["licence", "issue", "--to", "X", "--expires", expires])
        ok("issue needs --key", r.returncode == 2 and "usage" in r.stderr, r.stderr)
        r = run(["licence", "issue", "--key", k1, "--expires", expires])
        ok("issue needs --to", r.returncode == 2 and "usage" in r.stderr, r.stderr)
        r = run(["licence", "issue", "--key", k1, "--to", "X", "--expires", "2026-13-40"])
        ok("issue refuses an impossible date", r.returncode == 2 and "YYYY-MM-DD" in r.stderr, r.stderr)
        r = run(["licence", "issue", "--key", k1, "--to", "X", "--expires", "2020-01-01"])
        ok("issue refuses a date that has already passed",
           r.returncode == 2 and "already expired" in r.stderr, r.stderr)
        x1 = os.path.join(d, "today.json")
        r = run(["licence", "issue", "--key", k1, "--to", "X", "--expires", today.isoformat(), "--out", x1])
        ok("issue accepts a licence that ends today", r.returncode == 0, r.stderr)
        quoted = os.path.join(d, "quoted.json")
        r = run(["licence", "issue", "--key", k1, "--to", 'Bad "Name"', "--expires", expires, "--out", quoted])
        ok("issue refuses a quote in the licensee name", r.returncode == 2 and "quote" in r.stderr, r.stderr)
        short = os.path.join(d, "short.key")
        write(short, "abcd\n")
        r = run(["licence", "issue", "--key", short, "--to", "X", "--expires", expires,
                 "--out", os.path.join(d, "x.json")])
        ok("issue refuses a short key file", r.returncode == 2 and "64 hex characters" in r.stderr, r.stderr)
        r = run(["licence", "issue", "--key", os.path.join(d, "missing.key"), "--to", "X",
                 "--expires", expires])
        ok("issue refuses a missing key file", r.returncode == 2, r.stderr)

        # -- verify: good, wrong key, unproven ----------------------------------
        r = run(["licence", "verify", lic, "--pub", pub1])
        ok("verify accepts a good licence", r.returncode == 0 and "OK: licence verified" in r.stdout,
           r.stdout + r.stderr)
        ok("verified output names the licensee", "Example Bank Ltd" in r.stdout, r.stdout)
        r = run(["license", "verify", lic, "--pub", pub1])
        ok("the US spelling 'license' works too", r.returncode == 0, r.stdout + r.stderr)
        r = run(["licence", "verify", lic])
        ok("verify without --pub refuses a signed licence",
           r.returncode == 1 and "pass --pub" in r.stdout, r.stdout)
        r = run(["licence", "verify", lic, "--pub", pub2])
        ok("a licence issued with another key names the wrong field",
           r.returncode == 1 and "different key" in r.stdout and "pub" in r.stdout, r.stdout)
        r = run(["licence", "verify", lic, "--pub", k1])
        ok("a signing key file is not a public key", r.returncode == 1, r.stdout)

        # -- verify: edited -----------------------------------------------------
        edited = dict(b)
        edited["to"] = "Other Bank Ltd"
        e1 = os.path.join(d, "edited-to.json")
        write(e1, canonical(edited))
        r = run(["licence", "verify", e1, "--pub", pub1])
        ok("an edited licensee fails the signature",
           r.returncode == 1 and "signature" in r.stdout, r.stdout)

        edited = dict(b)
        edited["expires"] = "2000-01-01"
        e2 = os.path.join(d, "edited-expiry.json")
        write(e2, canonical(edited))
        r = run(["licence", "verify", e2, "--pub", pub1])
        ok("an edited expiry date fails the signature, not just the date check",
           r.returncode == 1 and "signature" in r.stdout and "EXPIRED" not in r.stdout, r.stdout)

        edited = dict(b)
        edited["id"] = "0" * 16 if b["id"] != "0" * 16 else "1" * 16
        e3 = os.path.join(d, "edited-id.json")
        write(e3, canonical(edited))
        r = run(["licence", "verify", e3, "--pub", pub1])
        ok("an edited licence id fails verification", r.returncode == 1 and "signature" in r.stdout, r.stdout)

        edited = dict(b)
        edited["sig"] = ("0" if edited["sig"][0] != "0" else "1") + edited["sig"][1:]
        e4 = os.path.join(d, "edited-sig.json")
        write(e4, canonical(edited))
        r = run(["licence", "verify", e4, "--pub", pub1])
        ok("an edited signature fails verification", r.returncode == 1 and "signature" in r.stdout, r.stdout)

        spaced = os.path.join(d, "spaced.json")
        write(spaced, open(lic).read().replace('","', '", "'))
        r = run(["licence", "verify", spaced, "--pub", pub1])
        ok("a reformatted licence is refused as non-canonical",
           r.returncode == 1 and ("canonical" in r.stdout or "edited" in r.stdout), r.stdout)

        # -- verify: expired ----------------------------------------------------
        r = run(["licence", "verify", lic, "--pub", pub1, "--at", after])
        ok("an expired licence exits 1", r.returncode == 1, r.stdout)
        ok("expired output says EXPIRED and names the end date",
           "EXPIRED" in r.stdout and expires in r.stdout, r.stdout)
        r = run(["licence", "verify", lic, "--pub", pub1, "--at", expires])
        ok("the expiry date itself is still valid (inclusive)", r.returncode == 0, r.stdout)
        r = run(["licence", "verify", lic, "--pub", pub1, "--at", "not-a-date"])
        ok("verify refuses a bad --at date", r.returncode == 2 and "YYYY-MM-DD" in r.stderr, r.stderr)

        # -- unsigned ------------------------------------------------------------
        unsigned = dict(b)
        for key in ("alg", "pub", "sig"):
            del unsigned[key]
        u = os.path.join(d, "unsigned.json")
        write(u, canonical(unsigned))
        r = run(["licence", "verify", u])
        ok("an unsigned licence exits 3, not 0", r.returncode == 3, r.stdout)
        ok("an unsigned licence is reported as unproven",
           "UNPROVEN" in r.stdout and "anyone could have written it" in r.stdout, r.stdout)
        r = run(["licence", "verify", u, "--pub", pub1])
        ok("an unsigned licence rejects a --pub", r.returncode == 1 and "not signed" in r.stdout, r.stdout)

        # -- refusals ------------------------------------------------------------
        pol = os.path.join(d, "policy.bundle")
        write(pol, '{"v":1,"kind":"agentweir-policy","name":"p.conf","created":"x"}\n')
        r = run(["licence", "verify", pol, "--pub", pub1])
        ok("a policy bundle is not a licence",
           r.returncode == 1 and "not an agentweir licence" in r.stdout, r.stdout)
        r = run(["licence", "verify", os.path.join(d, "missing.json"), "--pub", pub1])
        ok("verify refuses a missing file", r.returncode == 1 and "cannot read licence" in r.stdout, r.stdout)
        r = run(["licence"])
        ok("licence with no subcommand exits 2", r.returncode == 2 and "usage" in r.stderr, r.stderr)
        r = run(["licence", "bogus"])
        ok("an unknown licence subcommand exits 2",
           r.returncode == 2 and "unknown licence subcommand" in r.stderr, r.stderr)
        r = run(["licence", "verify"])
        ok("verify with no file exits 2", r.returncode == 2 and "usage" in r.stderr, r.stderr)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print(f"{passed + failed} checks, {passed} PASS, {failed} FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
