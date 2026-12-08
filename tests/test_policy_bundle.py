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


def run(args, cwd=None):
    return subprocess.run([BIN] + args, capture_output=True, text=True, cwd=cwd)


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
    """The exact line `agentweir policy sign` writes, so an edit is not undone
    by re-serialising with different spacing."""
    return json.dumps(b, separators=(",", ":")) + "\n"


POLICY_V1 = """# approved for the backend team
mode = enforce
allow = api.example.com
allow = *.github.com
allow_ports = 443
deny_tool = shell_exec
"""

POLICY_V2 = """mode = monitor
allow = api.example.com
allow = api.openai.com
allow_ports = 80
deny_tool = run_command
"""


def main():
    d = tempfile.mkdtemp(prefix="agentweir-policy-bundle-")
    try:
        p1 = os.path.join(d, "policy.conf")
        p2 = os.path.join(d, "policy2.conf")
        write(p1, POLICY_V1)
        write(p2, POLICY_V2)

        # -- key generation ----------------------------------------------------
        k1 = os.path.join(d, "k1.key")
        k2 = os.path.join(d, "k2.key")
        r = run(["policy", "keygen", "--out", k1])
        ok("keygen exits 0", r.returncode == 0, r.stderr)
        m = re.search(r"public key: ([0-9a-f]{64})", r.stdout)
        ok("keygen prints a 32-byte public key", bool(m), r.stdout)
        pub1_text = m.group(1) if m else ""
        pub1 = os.path.join(d, "pub1.hex")
        write(pub1, pub1_text + "\n")
        st = os.stat(k1)
        ok("key file is 0600", (st.st_mode & 0o777) == 0o600, oct(st.st_mode))
        r = run(["policy", "keygen", "--out", k2])
        pub2 = os.path.join(d, "pub2.hex")
        write(pub2, re.search(r"public key: ([0-9a-f]{64})", r.stdout).group(1) + "\n")
        ok("two keygens give different keys", open(pub1).read() != open(pub2).read())

        # -- sign and verify ---------------------------------------------------
        b1 = os.path.join(d, "policy.bundle")
        r = run(["policy", "sign", p1, "--key", k1, "--out", b1])
        ok("signed bundle written", r.returncode == 0 and os.path.exists(b1), r.stderr)
        ok("sign names the policy and sha256", "policy: policy.conf" in r.stdout and "sha256" in r.stdout, r.stdout)
        ok("sign prints the public key to distribute", pub1_text in r.stdout, r.stdout)

        bundle = load(b1)
        ok("bundle embeds the policy bytes exactly",
           bytes.fromhex(bundle["policy_hex"]).decode() == POLICY_V1)
        ok("bundle is one canonical JSON line with a trailing newline",
           open(b1).read() == canonical(bundle))
        ok("signed bundle carries alg/pub/sig",
           bundle["alg"] == "ed25519" and len(bundle["pub"]) == 64 and len(bundle["sig"]) == 128)

        r = run(["policy", "verify", b1, "--pub", pub1])
        ok("verify accepts a good bundle", r.returncode == 0 and "OK: policy bundle verified" in r.stdout,
           r.stdout + r.stderr)
        r = run(["policy", "verify", b1])
        ok("verify without --pub refuses a signed bundle", r.returncode == 1 and "pass --pub" in r.stdout, r.stdout)
        r = run(["policy", "verify", b1, "--pub", pub2])
        ok("verify with another key says which field is wrong",
           r.returncode == 1 and "different key" in r.stdout and "pub" in r.stdout, r.stdout)
        r = run(["policy", "verify", b1, "--pub", k1])
        ok("a signing key file is not a public key", r.returncode == 1, r.stdout)

        # -- a bundle edited after signing (the acceptance test) ---------------
        edited = load(b1)
        body = bytearray(bytes.fromhex(edited["policy_hex"]))
        body = body.replace(b"api.example.com", b"api.evil.com")
        edited["policy_hex"] = bytes(body).hex()
        eb = os.path.join(d, "edited.bundle")
        write(eb, canonical(edited))
        ok("the edited bundle is still valid JSON", isinstance(load(eb), dict))
        r = run(["policy", "verify", eb, "--pub", pub1])
        ok("edited policy fails verification", r.returncode == 1, r.stdout)
        ok("edited policy names the offending sha256 field",
           "sha256" in r.stdout and "edited after signing" in r.stdout, r.stdout)

        rebrand = load(b1)
        rebrand["created"] = "2026-01-01T00:00:00Z"
        rb = os.path.join(d, "rebrand.bundle")
        write(rb, canonical(rebrand))
        r = run(["policy", "verify", rb, "--pub", pub1])
        ok("edited creation time fails the signature", r.returncode == 1 and "signature" in r.stdout, r.stdout)

        resigned = load(b1)
        resigned["sig"] = ("0" if resigned["sig"][0] != "0" else "1") + resigned["sig"][1:]
        sb = os.path.join(d, "sig.bundle")
        write(sb, canonical(resigned))
        r = run(["policy", "verify", sb, "--pub", pub1])
        ok("edited signature fails verification", r.returncode == 1 and "signature" in r.stdout, r.stdout)

        spaced = os.path.join(d, "spaced.bundle")
        write(spaced, open(b1).read().replace('","', '", "'))
        r = run(["policy", "verify", spaced, "--pub", pub1])
        ok("reformatted bundle is refused as non-canonical",
           r.returncode == 1 and ("canonical" in r.stdout or "field" in r.stdout), r.stdout)

        nog = os.path.join(d, "not-a-bundle")
        write(nog, POLICY_V1)
        r = run(["policy", "verify", nog, "--pub", pub1])
        ok("a plain policy file is not accepted as a bundle",
           r.returncode == 1 and "not an agentweir policy bundle" in r.stdout, r.stdout)

        # -- unsigned bundles ---------------------------------------------------
        bu = os.path.join(d, "unsigned.bundle")
        r = run(["policy", "sign", p1, "--out", bu])
        ok("unsigned bundle written", r.returncode == 0 and "unsigned" in r.stdout, r.stdout)
        r = run(["policy", "verify", bu])
        ok("unsigned bundle exits 3, not 0", r.returncode == 3, r.stdout)
        ok("unsigned bundle is reported as unproven",
           "UNPROVEN" in r.stdout and "anyone could have written it" in r.stdout, r.stdout)
        ok("unsigned exit 3 is distinct from a failed check",
           run(["policy", "verify", bu, "--pub", pub1]).returncode == 1)
        r = run(["policy", "verify", bu, "--pub", pub1])
        ok("unsigned bundle rejects a --pub", r.returncode == 1 and "not signed" in r.stdout, r.stdout)
        ub = load(bu)
        ub["policy_hex"] = bytes(bytes.fromhex(ub["policy_hex"]).replace(b"api.example.com", b"api.evil.com")).hex()
        ub2 = os.path.join(d, "unsigned-edited.bundle")
        write(ub2, canonical(ub))
        r = run(["policy", "verify", ub2])
        ok("edited unsigned bundle fails its digest", r.returncode == 1 and "sha256" in r.stdout, r.stdout)

        bad = load(bu)
        bad_policy = "mode = enforce\nallow = example.com\nsurprise_key = 1\n"
        bad["policy_hex"] = bad_policy.encode().hex()
        bad["sha256"] = __import__("hashlib").sha256(bad_policy.encode()).hexdigest()
        bb = os.path.join(d, "bad-policy.bundle")
        write(bb, canonical(bad))
        r = run(["policy", "verify", bb])
        ok("a bundle cannot carry a policy the parser would reject",
           r.returncode == 1 and "embedded policy is invalid" in r.stdout, r.stdout)

        # -- refusals -----------------------------------------------------------
        r = run(["policy", "sign", os.path.join(d, "missing.conf")])
        ok("sign refuses a missing file", r.returncode == 2, r.stdout + r.stderr)
        pinvalid = os.path.join(d, "invalid.conf")
        write(pinvalid, "mode = enforce\nallow = *.*.example.com\n")
        r = run(["policy", "sign", pinvalid, "--key", k1])
        ok("sign refuses an invalid policy", r.returncode == 2 and "invalid policy" in r.stderr, r.stderr)
        short = os.path.join(d, "short.key")
        write(short, "abcd\n")
        r = run(["policy", "sign", p1, "--key", short, "--out", os.path.join(d, "x.bundle")])
        ok("a short key file is refused", r.returncode == 2 and "64 hex characters" in r.stderr, r.stderr)
        nonhex = os.path.join(d, "nonhex.key")
        write(nonhex, "z" * 64)
        r = run(["policy", "sign", p1, "--key", nonhex, "--out", os.path.join(d, "x.bundle")])
        ok("a non-hex key file is refused", r.returncode == 2 and "not valid hex" in r.stderr, r.stderr)
        upper = os.path.join(d, "upper.key")
        write(upper, open(k1).read().strip().upper() + "\n")
        up = os.path.join(d, "upper.bundle")
        r = run(["policy", "sign", p1, "--key", upper, "--out", up])
        ok("uppercase hex in a key file works", r.returncode == 0 and pub1_text in r.stdout, r.stderr)
        r = run(["policy", "verify", up, "--pub", pub1])
        ok("a bundle signed from uppercase hex verifies", r.returncode == 0, r.stdout)

        # -- diff ---------------------------------------------------------------
        b2 = os.path.join(d, "policy2.bundle")
        r = run(["policy", "sign", p2, "--key", k1, "--out", b2])
        ok("second signed bundle written", r.returncode == 0, r.stderr)
        r = run(["policy", "diff", b1, b2])
        out = r.stdout
        ok("diff exits 1 when rules change", r.returncode == 1, out)
        ok("diff shows the mode change", "mode: enforce -> monitor" in out, out)
        ok("diff shows removed and added hosts", "- allow *.github.com" in out and "+ allow api.openai.com" in out, out)
        ok("diff shows port changes", "- allow_ports 443" in out and "+ allow_ports 80" in out, out)
        ok("diff shows tool-rule changes",
           "- deny_tool shell_exec" in out and "+ deny_tool run_command" in out, out)
        ok("diff labels both sides", "signed ed25519" in out and "bundle" in out, out)
        r = run(["policy", "diff", b1, b1])
        ok("diff of a bundle with itself exits 0", r.returncode == 0 and "no semantic differences" in r.stdout, r.stdout)
        r = run(["policy", "diff", p1, b2])
        ok("diff accepts a bundle against a plain policy file", r.returncode == 1 and "+ allow api.openai.com" in r.stdout, r.stdout)
        p1c = os.path.join(d, "policy-commented.conf")
        write(p1c, "# same rules, different comment\n" + POLICY_V1)
        r = run(["policy", "diff", p1, p1c])
        ok("a comment-only change is not a semantic difference",
           r.returncode == 0 and "differ in bytes" in r.stdout, r.stdout)
        r = run(["policy", "diff", b1, os.path.join(d, "nope.bundle")])
        ok("diff exits 2 on a missing file", r.returncode == 2, r.stdout + r.stderr)

        # A rollback is also just a signed bundle: no server, no counter.
        r = run(["policy", "verify", b1, "--pub", pub1])
        ok("an older signed bundle still verifies after a newer one exists", r.returncode == 0, r.stdout)
        r = run(["policy", "diff", b1, b2])
        ok("diff is the only way to see a rollback", "allow *.github.com" in r.stdout, r.stdout)

        # -- selftest carries the RFC 8032 vectors ------------------------------
        r = run(["selftest"])
        ok("selftest exit 0", r.returncode == 0, r.stdout + r.stderr)
        ok("selftest runs the ed25519 RFC 8032 vectors",
           len(re.findall(r"PASS ed25519 rfc8032 vector", r.stdout)) == 3, r.stdout)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print(f"{passed + failed} checks, {passed} PASS, {failed} FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
