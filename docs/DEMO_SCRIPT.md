# Demo script (2 minutes, phone or laptop)

Every command below was run in this order before this file was written, on Linux
x86_64, against the binary built from this tree. Expected output is quoted, not
paraphrased. Keep the recording to one terminal, no cuts, so the blocks and the
verification are visibly the same session.

Setup once: install per `README.md`, then work in an empty directory.

## 0:00 — it runs
```
agentweir selftest
```
`PASS` lines only, exit 0. This proves the hash implementation, not security.
(The count grows as vectors are added; `v0.4.0` prints seven.)

## 0:05 — a starting policy
```
agentweir init --preset claude-code policy.conf
```
Prints `wrote policy.conf (preset claude-code)` and `REVIEW THIS FILE: host list is
a starting point, not a guarantee.` Say out loud that this list is a guess.

## 0:15 — two things get blocked
```
agentweir run --policy policy.conf --log audit.jsonl -- \
  sh -c 'curl -sS -m 3 -o /dev/null https://example.com; curl -sS -m 2 http://169.254.169.254/'
```
On stderr: `agentweir: BLOCKED example.com:443 - host not in allowlist`, then
`agentweir: BLOCKED 169.254.169.254:80 - host not in allowlist`. The second is the
cloud metadata address, the classic credential-theft target. Both curls fail.
Narration: "the agent asked for the internet and for the machine's own credentials;
the policy said no to both."

## 0:45 — the record
```
agentweir report audit.jsonl
```
Two host rows, each `BLOCKED 1`, plus a record summary. This is the same session
you just watched, read back from the log.

## 1:00 — the artifact a client or auditor gets
```
agentweir evidence audit.jsonl --out report.html
```
`wrote report.html`. Open it: period, hosts, blocked attempts, and the limitations
section printed in the report itself. Narration: "the report says what it cannot
prove, on the page, not in a footnote."

## 1:20 — tampering is visible
```
cp audit.jsonl tampered.jsonl
python3 - <<'PY'
p = 'tampered.jsonl'
lines = open(p).read().splitlines()
lines[1] = lines[1].replace('example.com', 'evil.example')
open(p, 'w').write("\n".join(lines) + "\n")
PY
agentweir verify tampered.jsonl
```
`FAILED: tampered.jsonl line 2: hash mismatch (record was modified)`, exit 1.

## 1:35 — truncation is visible too
```
head -c 32 /dev/urandom > key.txt   # checkpoint signs with a key file you hold
agentweir checkpoint audit.jsonl --key key.txt
python3 - <<'PY'
p = 'audit.jsonl'
lines = open(p).read().splitlines()
open(p, 'w').write("\n".join(lines[:-2]) + "\n")
PY
agentweir verify audit.jsonl --key key.txt
```
`FAILED: checkpoint: the log ends at record 4 but the checkpoint is at 6 (records
were truncated)`, exit 1. Without a checkpoint held somewhere else, cutting the end
off is not detectable — the tool says so in its own output.

## 1:55 — close
One sentence: "Audit evidence and default-deny control for AI coding agents. Not a
sandbox by default, HTTPS content is not inspected, and it has not been
independently reviewed."

## What not to say on camera
No "secure", "safe", "compliant", "certified", "prevents data loss", "sandbox", or
"enterprise-grade". No comparing to a named vendor's weakness. The log is evidence
of what this tool decided, not proof that nothing else happened.
