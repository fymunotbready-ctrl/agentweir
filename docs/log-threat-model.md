# The event log: what tampering it can and cannot detect

This is the threat model for the log file (`agentweir-audit.jsonl` by default)
and its checkpoints. It says exactly what an investigator may conclude from a
log that verifies, and what they may not.

Every claim below is covered by a test in `tests/test_log.py`. If a claim is not
tested, it is not made.

## What the log is

One JSON Lines file, schema v2, one hash chain covering every event type. Each
record contains:

```json
{"v":2,"seq":12,"id":"evt_12","ts":"2026-11-30T10:15:02Z","session":"sess_1a2b3c4d",
 "agent":"coder-1","type":"net.connect","layer":"net","confidence":"enforced",
 "decision":"deny","rule":"","reason":"host not in allowlist",
 "conn":7,"host":"example.com","port":443,"method":"CONNECT",
 "prev":"<hash of record 11>","hash":"<sha256 of this record without the hash field>"}
```

`seq` is global and never restarts, including after rotation. `confidence` is
`enforced` (a choke point refused or admitted it), `observed` (seen, not
blocked) or `best_effort` (may be incomplete).

## What is detected

| Tampering | Detected? | How |
|---|---|---|
| Editing a field in any record | **Yes** | that record's `hash` no longer matches its content |
| Deleting a record from the middle | **Yes** | the next record's `prev` no longer matches |
| Reordering records | **Yes** | both the `prev` link and `seq` break |
| Inserting a record | **Yes** | the inserted record breaks the chain at either side |
| Removing a whole rotated file from the middle | **Yes** | `seq` jumps at the file boundary |
| Cutting off the newest records, with a checkpoint | **Yes** | the log is shorter than the checkpoint says, or record N does not match |
| Rewriting the whole chain, with a signed checkpoint | **Yes** | the signature over `(seq, last hash, timestamp)` no longer matches, and the record at that position has a different hash |
| A forged or edited checkpoint, if you verify with `--key` | **Yes** | HMAC-SHA256 over the checkpoint contents |
| Truncation when no checkpoint exists | **No** | a shortened chain is a perfectly valid chain |
| Deleting the oldest rotated file (already pruned) | **No** | rotation defines it as gone; the chain anchors on the oldest record present |

## What is not detected, at all

- **Full rebuild.** Without a signed checkpoint you hold elsewhere, someone with
  write access to the directory can delete everything and rebuild a coherent
  chain of fabricated events. Hash chains prove consistency, not authorship.
- **A compromised process with the log directory mounted writable.** The tool
  writes what it observes; an attacker who can write the log can also wait and
  edit it while it is being written. Ship logs off the machine in real time for
  anything adversarial.
- **Clock manipulation.** Timestamps are local wall-clock time. `seq` and the
  chain order are trustworthy; `ts` is not evidence of when something happened.
- **Secrets in unusual shapes.** Redaction is a set of patterns (GitHub, OpenAI,
  AWS, Slack, Google, GitLab, JWTs, bearer tokens, `name=value` credentials, PEM
  blocks). A secret split across fields, encoded, or in an unrecognised format is
  written. Treat the log as reduced-risk, not secret-free.
- **Partial capture.** The log only contains what reached a choke point. Anything
  a program does without going through the proxy, or through a layer that is not
  implemented yet, is simply absent; absence is not proof of absence.

## Several writers, one chain

The proxy, `mcp-proxy` and `emit` invocations may all append to the same log.
Each append takes an advisory lock on `LOG.lock`, reads the current tail, checks
that record's own hash, and writes the next record while still holding the lock,
so the chain cannot fork or reuse a sequence number. Readers (`verify`, `report`,
`suggest`, `checkpoint`, and the open in every writer) take a shared lock, so a
record that is half-written is not reported as tampering.

This is coordination, not protection: a program that ignores the lock can still
append garbage, and `verify` will report the resulting break. The lock file sits
next to the log and can be removed when the log is archived; it holds no data.

## Checkpoints in practice

A checkpoint is a small file next to the log (`LOG.checkpoint`) holding the
chain position, the tail hash and an HMAC over both plus a timestamp.

```
agentweir checkpoint audit.jsonl --key ~/.config/agentweir/log.key
agentweir verify audit.jsonl --key ~/.config/agentweir/log.key
```

- Write one at the end of every session, and periodically during long ones. The
  more often you write one, the less a truncation can hide.
- The key is a local file, at least 16 bytes. It is not a substitute for
  publishing the tail hash somewhere the attacker cannot write (a ticket, a
  commit, another machine). If you need a third party to be convinced rather than
  just yourself, copy the checkpoint off the machine.
- Without `--key`, `verify` still checks that the log is at least as long as the
  checkpoint and that record N matches; it cannot tell whether the *checkpoint*
  was rewritten.
- The cloud API accepts the checkpoint next to the log on upload. It checks that
  record N is present with the checkpoint's tail hash, which catches a log
  re-hashed after the checkpoint was taken. It does not check the HMAC (the key
  stays local and is never uploaded), so a rewrite that also replaces the
  checkpoint is caught only by `agentweir verify --key` offline. The chain and
  checkpoint verdicts are stored on the session, so the session page keeps
  showing them after the upload response is gone.

## Why the tester should trust the implementation

The chain is re-verified independently in Python (`hashlib` + `json.dumps`) in
`tests/test_log.py`, across rotated files, so a bug in the C++ verifier cannot
hide a broken log. `tests/test_phase2.py` does the same for records written by
several processes at once (the MCP proxy and 20 concurrent emitters). Both are
part of `make test`.

## Not claimed

This is not tamper-*proof*. It is tamper-*evident* under the conditions above.
It is not a compliance control, not an audit certification, and not a substitute
for collecting logs in a system the agent cannot write to.
