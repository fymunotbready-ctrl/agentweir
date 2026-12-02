"""Focused tests for the AgentTrace module."""
import json
import os
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from agenttrace.replay import load_events, summary, verify_chain, iter_events
from agenttrace.evals import run_evals, no_blocked_network
from agenttrace.regression import diff


def _events():
    return [
        {"v": 2, "seq": 1, "type": "proc.exec", "layer": "kernel", "decision": "allow"},
        {"v": 2, "seq": 2, "type": "net.connect", "decision": "deny", "host": "evil.com"},
        {"v": 2, "seq": 3, "type": "file.write", "data": {"large": True}},
        {"v": 2, "seq": 4, "type": "tool.call", "decision": "deny"},
    ]


def test_summary_counts():
    ev = _events()
    s = summary(ev)
    assert s["total"] == 4
    assert s["hosts"] == ["evil.com"]
    assert s["blocked_hosts"] == ["evil.com"]
    assert s["types"]["net.connect"] == 1


def test_load_events_sorted_and_skips_bad_lines(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text('{"seq":2,"type":"b"}\nnot json\n{"seq":1,"type":"a"}\n')
    ev = load_events(str(p))
    assert [e["seq"] for e in ev] == [1, 2]


def test_evals_failures():
    ev = _events()
    ok, results = run_evals(ev)
    assert ok is False
    rules = {r["rule"]: r["pass"] for r in results}
    assert rules["no_blocked_network"] is False
    assert rules["no_large_files"] is False
    assert rules["no_denied_tools"] is False


def test_evals_custom_rules():
    ev = [_events()[0]]
    ok, results = run_evals(ev, rules=[no_blocked_network])
    assert ok is True
    assert len(results) == 1


def test_regression_diff():
    base = [{"v": 2, "seq": 1, "type": "proc.exec"}]
    cur = [{"v": 2, "seq": 1, "type": "proc.exec"}, {"v": 2, "seq": 2, "type": "net.connect", "host": "x.com"}]
    changes = diff(base, cur)
    kinds = {c["kind"] for c in changes}
    assert "hosts_added" in kinds
    assert "event_count_changed" in kinds


def test_verify_chain_binary():
    binary = os.path.join(ROOT, "agentweir")
    if not os.path.exists(binary):
        pytest.skip("agentweir binary not built")
    # build a verified log via the binary
    tmp = tempfile.mkdtemp()
    pol = os.path.join(tmp, "p.conf")
    log = os.path.join(tmp, "l.jsonl")
    open(pol, "w").write("mode = enforce\nallow = 127.0.0.1\nallow_ports = 80\n")
    subprocess.run([binary, "run", "--policy", pol, "--log", log, "--", "true"], capture_output=True)
    ok, msg = verify_chain(binary, log)
    assert ok is True, msg


def test_ci_cli_json():
    binary = os.path.join(ROOT, "agentweir")
    if not os.path.exists(binary):
        pytest.skip("agentweir binary not built")
    tmp = tempfile.mkdtemp()
    pol = os.path.join(tmp, "p.conf")
    log = os.path.join(tmp, "l.jsonl")
    open(pol, "w").write("mode = enforce\nallow = 127.0.0.1\nallow_ports = 80\n")
    subprocess.run([binary, "run", "--policy", pol, "--log", log, "--", "true"], capture_output=True)
    r = subprocess.run([sys.executable, "-m", "agenttrace", log, "--binary", binary, "--json"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode in (0, 1)
    import json as _j
    data = _j.loads(r.stdout)
    assert "overall_pass" in data
    assert "summary" in data
