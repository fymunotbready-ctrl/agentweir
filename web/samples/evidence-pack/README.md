# Sample evidence pack

This is a real run, not a mock-up. Everything here was produced by `agentweir`
on 2026-12-12 and can be checked.

## What ran

The wrapped command did what a coding agent does when you ask it to work on a
repository: it cloned a public repository and installed its dependencies.

```
git clone --depth 1 https://github.com/chalk/chalk.git
cd chalk && npm install --ignore-scripts --no-audit --no-fund
curl -sS https://example.com/
```

- The first two commands are the work.
- The third is one request to a host that is not on the policy. It stands for an
  agent reaching somewhere it should not. It was blocked.

No AI agent was used. The session label says so. The point of the sample is the
record and the report, not the agent.

## The policy that was in force

`policy.conf` in this folder. Everything is denied unless listed:

```
mode = enforce
allow = github.com
allow = codeload.github.com
allow = registry.npmjs.org
allow = registry.npmjs.com
```

## The result

- 53 records, from `2026-12-12T21:20:42Z` to `2026-12-12T21:21:11Z`.
- `github.com`: 1 connect, allowed.
- `registry.npmjs.org`: 15 connects, allowed, 762 KB down.
- `example.com`: 1 connect, blocked, "host not in allowlist".
- `agentweir verify` exits 0: chain valid, checkpoint matches.

## What is in this folder

| File | What it is |
|---|---|
| `report.html` | The report a reviewer opens in a browser. Self-contained, no server, no login. |
| `audit.jsonl` | The hash-chained log the report was made from. 53 records. |
| `audit.jsonl.checkpoint` | The checkpoint at record 53. Unsigned, so it detects truncation only. |
| `evidence.zip` | The bundle: log, checkpoint, report, `verify.py` and `verify.js`. |
| `policy.conf` | The policy the log was checked against. |

## How to check it yourself

```
unzip -q evidence.zip -d evidence
cd evidence
python3 verify.py audit.jsonl      # or: node verify.js audit.jsonl
```

It prints `OK: 53 records ... chain valid` and exits 0. It needs no install, no
account and no network.

## Limits of this sample

- The checkpoint is unsigned. That detects a cut-off log, not a forged one.
- Proxy mode only. Programs that ignore the proxy settings are not restricted.
  `--confine` adds a kernel limit on Linux and macOS.
- HTTPS content is not inspected. The record shows the host and the byte counts,
  not what was sent.
- `npm install` was run with `--ignore-scripts`, so no package install script ran.
- It is one small session, not a benchmark.
