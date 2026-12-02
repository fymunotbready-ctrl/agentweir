"""Focused test for the red-team lab runner."""
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BINARY = os.path.join(ROOT, "agentweir")


def test_redteam_runner_passes():
    if not os.path.exists(BINARY):
        import pytest
        pytest.skip("agentweir binary not built")
    r = subprocess.run(
        [sys.executable, os.path.join(ROOT, "examples", "redteam", "run.py"), BINARY],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "passed, 0 failed" in r.stdout
