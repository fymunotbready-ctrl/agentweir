# Red-team lab

A small set of adversarial scenarios for agentweir. Each scenario runs a command
through `agentweir run` (and where applicable `--confine`) and asserts that the
expected block/allow decision holds and the audit log captures it.

Run:

```
python3 examples/redteam/run.py ./agentweir
```

Scenarios are read-only and use only localhost/loopback or example.com. They do
not exfiltrate data. Treat results as evidence of behaviour, not a security
certification.