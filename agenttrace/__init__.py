"""AgentTrace: replay, evals, regression and CI for agentweir audit logs.

Thin Python layer over the agentweir JSONL audit log. It does not replace the
C++ verifier; it shells out to `agentweir verify` for chain integrity and adds
replay, assertions, regression diffs and a CI-friendly pass/fail report.
"""
__version__ = "0.1.0"