# Gate example

Two small, hand-built audit logs and one approved policy, used by `ci.yml` to
exercise `agentweir gate` and `actions/agent-gate` without running an agent.

```
./agentweir gate examples/gate/audit.jsonl --policy examples/gate/policy.conf   # exit 0
./agentweir gate examples/gate/bad.jsonl   --policy examples/gate/policy.conf   # exit 1, names the host
```

| File | What it is |
|---|---|
| `policy.conf` | The approved policy: `api.example.com` on port 443 only |
| `audit.jsonl` | A hash-chained log whose records match that policy (one connection, one tool call, one file write) |
| `bad.jsonl` | The same first record, then a connection to `telemetry.unknown-host.example` that the proxy recorded as denied |

The logs were written by a small script that hashes each record the way
`agentweir` does (SHA-256 over the record body without its `hash` field), so they
are valid chains the verifier accepts, not text that only looks like a log.
They are fixtures for the exit codes, not evidence of any real session.

Roll your own in CI by gating the log your agent actually produced:

```yaml
- run: ./agentweir run --policy policy.conf --log audit.jsonl -- your-agent ...
- uses: fymunotbready-ctrl/agentweir/actions/agent-gate@v0.3.0
  with:
    log: audit.jsonl
    policy: policy.conf
```

The action appends its findings to `$GITHUB_STEP_SUMMARY` and re-raises the
gate's exit code, so the job fails on a contradiction and the job page shows
which records caused it.
