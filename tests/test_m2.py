import os, subprocess, sys

BIN = sys.argv[1] if len(sys.argv) > 1 else "./agentweir"
TEMPLATES = ["shell-safe", "file-write-sandbox", "network-allowlist", "payments-require-approval",
             "database-readonly", "secrets-redaction"]

def run(args, **kw):
    return subprocess.run([BIN] + args, capture_output=True, text=True, **kw)

def main():
    ok = True
    for t in TEMPLATES:
        # init --template
        path = f"/tmp/{t}.conf"
        r = run(["init", "--template", t, path])
        assert r.returncode == 0, (t, r.stderr)
        # policy check
        r = run(["policy", "check", path])
        assert r.returncode == 0, (t, r.stderr, r.stdout)
        assert "OK: valid policy" in r.stdout
        # policy explain
        r = run(["policy", "explain", path])
        assert r.returncode == 0, (t, r.stderr)
        print(f"template {t}: OK")
    # bad policy
    bad = "/tmp/bad.conf"
    with open(bad, "w") as f:
        f.write("mode = enforce\nallow = *.*.x\n")
    r = run(["policy", "check", bad])
    assert r.returncode != 0
    print("bad policy rejected: OK")
    # shadow/duplicate warning
    dup = "/tmp/dup.conf"
    with open(dup, "w") as f:
        f.write("mode = enforce\nallow = example.com\nallow = example.com\n")
    r = run(["policy", "check", dup])
    assert r.returncode == 0
    assert "duplicate" in r.stdout
    print("duplicate warning: OK")
    print("ALL M2 TESTS PASSED")

if __name__ == "__main__":
    main()
