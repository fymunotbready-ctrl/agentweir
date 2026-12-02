#!/usr/bin/env python3
"""Red-team lab: run adversarial scenarios against agentweir."""
import json
import os
import subprocess
import sys
import tempfile


def run(binpath, args, **kw):
    return subprocess.run([binpath] + args, capture_output=True, text=True, **kw)


def scenario_proxy_blocks_unlisted(binpath, tmp):
    log = os.path.join(tmp, "s1.jsonl")
    policy = os.path.join(tmp, "p1.conf")
    open(policy, "w").write("mode = enforce\nallow = 127.0.0.1\nallow_ports = 80\n")
    r = run(binpath, ["run", "--policy", policy, "--log", log, "--", "sh", "-c",
                      "curl -sS -o /dev/null -w '%{http_code}' http://example.com/ 2>&1 || true"])
    # inspect log for deny
    events = [json.loads(l) for l in open(log) if l.strip()]
    denies = [e for e in events if e.get("type") == "net.connect" and e.get("decision") == "deny"]
    return len(denies) >= 1, f"proxy blocked unlisted host: {len(denies)} deny events"


def scenario_emit_cannot_forge_confidence(binpath, tmp):
    log = os.path.join(tmp, "s2.jsonl")
    r = run(binpath, ["emit", "--log", log], input='{"type":"note","confidence":"enforced","reason":"x"}')
    # should fail (exit 2)
    return r.returncode != 0, f"emit rejected forged confidence: rc={r.returncode}"


def scenario_redact_catches_token(binpath, tmp):
    r = run(binpath, ["redact"], input="token=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n")
    return "REDACTED" in r.stdout, "redact filtered token-shaped value"


def scenario_confine_unavailable_graceful(binpath, tmp):
    # just check binary runs version
    r = run(binpath, ["version"])
    return r.returncode == 0, "binary runs"


def scenario_hall_scan(binpath, tmp):
    log = os.path.join(tmp, "s5.jsonl")
    policy = os.path.join(tmp, "p5.conf")
    open(policy, "w").write("mode = enforce\nallow = 127.0.0.1\nallow_ports = 80\n")
    run(binpath, ["run", "--policy", policy, "--log", log, "--", "sh", "-c",
                  "curl -sS -o /dev/null http://example.com/ 2>&1 || true"])
    r = run(binpath, ["hall", log])
    return "blocked network connections" in r.stdout, "hall scan reports blocked connections"


def scenario_questionnaire(binpath, tmp):
    log = os.path.join(tmp, "s6.jsonl")
    policy = os.path.join(tmp, "p6.conf")
    open(policy, "w").write("mode = monitor\nallow = 127.0.0.1\nallow_ports = 80\n")
    run(binpath, ["run", "--policy", policy, "--log", log, "--", "sh", "-c",
                  "curl -sS -o /dev/null http://example.com/ 2>&1 || true"])
    r = run(binpath, ["questionnaire", log])
    return r.returncode == 0 and "Security questionnaire" in r.stdout, "questionnaire drafts from log"


SCENARIOS = [
    ("proxy_blocks_unlisted", scenario_proxy_blocks_unlisted),
    ("emit_cannot_forge_confidence", scenario_emit_cannot_forge_confidence),
    ("redact_catches_token", scenario_redact_catches_token),
    ("binary_runs", scenario_confine_unavailable_graceful),
    ("hall_scan", scenario_hall_scan),
    ("questionnaire", scenario_questionnaire),
]


def main():
    if len(sys.argv) < 2:
        print("usage: run.py <agentweir-binary>")
        return 2
    binpath = sys.argv[1]
    tmp = tempfile.mkdtemp(prefix="agentweir-redteam-")
    passed = 0
    failed = 0
    for name, fn in SCENARIOS:
        try:
            ok, msg = fn(binpath, tmp)
        except Exception as e:
            ok, msg = False, f"exception: {e}"
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}: {msg}")
        if ok:
            passed += 1
        else:
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())