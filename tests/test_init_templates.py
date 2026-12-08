#!/usr/bin/env python3
"""Tests for the policy files `agentweir init` writes.

Usage: python3 tests/test_init_templates.py ./agentweir-asan

Every generated file is checked twice: as it is written, and with every
`# key = value` line uncommented. The second form is the one a reader actually
reaches for, so an example line that the parser would reject (a plural key name,
a comma-separated list, a host:port under `allow`) fails here rather than in
someone's first run.
"""
import os, re, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
TMP = tempfile.mkdtemp(prefix="aw-init-")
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


def run(*args):
    return subprocess.run([BIN, *args], capture_output=True, text=True, env=ENV, timeout=60)


def generates(name, args):
    path = os.path.join(TMP, name)
    r = run("init", *args, path)
    return path, r


def parses(path):
    r = run("policy", "check", path)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def uncomment(path):
    """Turns every `# key = value` line into a real one, leaving prose alone."""
    out = []
    for line in open(path):
        m = re.match(r"^#\s*([a-z_]+)\s*=\s*(.+?)\s*$", line)
        out.append("%s = %s\n" % (m.group(1), m.group(2)) if m else line)
    path = path + ".uncommented"
    with open(path, "w") as f:
        f.writelines(out)
    return path


PRESETS = ["claude-code", "codex", "cursor", "generic"]
TEMPLATES = ["shell-safe", "file-write-sandbox", "network-allowlist",
             "payments-require-approval", "database-readonly", "secrets-redaction"]

targets = [("default", os.path.join(TMP, "default.conf"), [])]
targets += [(p, os.path.join(TMP, "preset-%s.conf" % p), ["--preset", p]) for p in PRESETS]
targets += [(t, os.path.join(TMP, "template-%s.conf" % t), ["--template", t]) for t in TEMPLATES]

for label, path, args in targets:
    r = run("init", *args, path)
    text = open(path).read() if os.path.exists(path) else ""
    check("%s: init writes a file" % label, r.returncode == 0 and bool(text), r.stdout + r.stderr)

    ok, detail = parses(path)
    check("%s: the generated file parses" % label, ok, detail)

    check("%s: no plural key the parser would reject" % label,
          "deny_methods" not in text, text)
    check("%s: no comma-separated deny list" % label,
          not re.search(r"(?m)^#\s*deny_[a-z]+\s*=.*,", text), text)

    un = uncomment(path)
    ok, detail = parses(un)
    check("%s: the file still parses with every example line uncommented" % label, ok, detail)

print("== the examples a reader uncomments actually do something")
for label, path, args in targets:
    if not args or "--preset" not in args:
        continue
    un = uncomment(path)
    ok, detail = parses(un)
    check("%s: uncommented examples deny two HTTP methods" % label,
          ok and "denied methods: 2" in detail, detail)
    check("%s: uncommented examples deny two tools" % label,
          ok and "denied tools: 2" in detail, detail)

print("== the presets differ from each other")
bodies = {}
for p in PRESETS:
    path = os.path.join(TMP, "preset-%s.conf" % p)
    bodies[p] = open(path).read()
check("each preset names itself in the header",
      all(("--preset %s" % p) in bodies[p] for p in PRESETS),
      {p: bodies[p].splitlines()[0] for p in PRESETS})
check("the presets are not all the same host list",
      len({frozenset(re.findall(r"(?m)^allow = (.+)$", b)) for b in bodies.values()}) > 1)

print("== a generated file is usable as a policy, not just parseable")
path = os.path.join(TMP, "preset-claude-code.conf")
listed = [h for h in re.findall(r"(?m)^allow = (.+)$", open(path).read()) if "*" not in h]
check("the preset lists at least one literal host to check", bool(listed), open(path).read())
if listed:
    r = run("check", "--policy", path, "%s:443" % listed[0].strip())
    check("the default-deny preset allows what it lists", r.returncode == 0, r.stdout + r.stderr)
r = run("check", "--policy", path, "unlisted.invalid:443")
check("the default-deny preset still denies what it does not list", r.returncode == 1,
      r.stdout + r.stderr)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
