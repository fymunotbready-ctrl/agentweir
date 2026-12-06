# Demo script (2 minutes)

Recorded demo for AgentWeir.

1. (0:00) `agentweir selftest` — prints 4 PASS lines.
2. (0:10) `agentweir init --preset claude-code policy.conf` — generates a starting policy; note "REVIEW THIS FILE".
3. (0:20) `agentweir wrap --policy policy.conf --log audit.jsonl -- sh -c 'curl -s https://example.com; curl -s http://169.254.169.254/'` — monitor mode, logs a blocked exfil attempt and a metadata-IP attempt.
4. (0:45) `agentweir report audit.jsonl` — shows hosts contacted (allowed/blocked/would-block).
5. (1:00) `agentweir suggest audit.jsonl > mypolicy.conf` — draft allowlist; review every line.
6. (1:15) `agentweir evidence audit.jsonl --out report.html` — open report.html; show period, hosts, blocked attempts, limitations.
7. (1:35) Tamper demo: edit audit.jsonl, rerun `agentweir verify audit.jsonl` → "hash mismatch"; show FAILED banner in regenerated report.
8. (1:50) `agentweir checkpoint audit.jsonl --key key.txt` then truncate tail → verify reports truncation.
9. (2:00) Wrap up: "audit evidence and default-deny control for AI coding agents; not a sandbox, not reviewed."
EOF