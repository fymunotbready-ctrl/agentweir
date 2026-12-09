# Retention on a timer

`agentweir retain` is the command. A timer only decides when it runs. Three
starting points are in this folder, and each one calls `retain.sh` so the steps
are the same everywhere:

| File | For |
|---|---|
| `agentweir-retain.cron` | a plain host with cron |
| `agentweir-retain.service` + `.timer` | a systemd host |
| `retain.yml` | a CI job that brings the log to the runner |

`retain.sh` does four things, in this order:

1. Works out the cutoff date from `AGENTWEIR_RETAIN_DAYS`.
2. Runs `retain --dry-run`. If that fails, it stops and writes nothing.
3. Writes `retained-YYYYMMDD.jsonl`. It refuses to overwrite an existing file.
4. Runs `verify` on the new file and reports the result.

The source log is never edited. Deleting or archiving it is your decision, and
you should do it only after a copy is stored where the machine's users cannot
write, because a log's own directory is not a trust boundary.

Test it by hand before you put it on a timer:

```
make
AGENTWEIR_BIN=./agentweir AGENTWEIR_LOG=./audit.jsonl \
AGENTWEIR_RETAIN_DIR=./retained bash examples/retention/retain.sh
```

Two limits to know:

- Retaining does not prove the log was complete. It proves the kept records
  chain to the first one kept. A signed checkpoint is still what makes
  truncation visible, and `retain` does not re-sign one.
- A backup is not a retention policy. If your contract names a period, write the
  period and the storage location down, and put the timer's failure somewhere a
  person reads.
