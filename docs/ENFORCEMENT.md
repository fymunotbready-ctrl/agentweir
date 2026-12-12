# Enforcement: what stops an uncooperative program

A proxy only controls programs that use it. `--confine` asks the kernel instead.
This page shows the difference, measured, and what is still missing.

## The test

Same command twice, on Linux x86_64, 2026-12-12. `curl --noproxy "*"` is a
program that deliberately ignores proxy settings.

Policy for both runs:

```
mode = enforce
allow = example.com
```

### 1. Proxy mode (no `--confine`)

```
agentweir run --policy policy.conf --log proxy.jsonl -- \
  bash -c 'curl --noproxy "*" -sS -m 5 -o /dev/null -w "HTTP %{http_code}\n" https://example.com'
```

Result:

```
HTTP 200
curl exit:0
```

The request left the machine. `agentweir report proxy.jsonl` shows
`network blocked: 0` and no host row, because the traffic never reached the
proxy. This is the limit of proxy mode, and it is why `--confine` exists.

### 2. Kernel confinement (`--confine`)

```
agentweir run --confine --policy policy.conf --log confined.jsonl -- \
  bash -c 'curl --noproxy "*" -sS -m 5 -o /dev/null -w "HTTP %{http_code}\n" https://example.com'
```

Result:

```
agentweir: confined: user+network namespace, relay 127.0.0.1:19611 (direct egress has no route)
curl: (6) Could not resolve host: example.com
HTTP 000
curl exit:6
```

The same program, ignoring the proxy on purpose, could not reach the network.
The kernel removed the route, so there was nothing to bypass.

### 3. Allowed traffic still works under `--confine`

```
agentweir run --confine --policy policy.conf --log ok.jsonl -- \
  bash -c 'curl -sS -m 5 -o /dev/null -w "HTTP %{http_code}\n" https://example.com'
```

Result: `HTTP 200`, and `agentweir report ok.jsonl` shows
`example.com:443  1 allowed`.

## What each mode covers

| | Proxy mode | `--confine` on Linux | `--confine` on macOS |
|---|---|---|---|
| Program that honours proxy settings | blocked by policy | blocked by policy | blocked by policy |
| Program that ignores proxy settings | **not restricted** | **no route** | seatbelt denies outbound |
| AF_UNIX sockets (Docker socket) | not covered | not covered | denied by the same rule |
| Files | not covered | best-effort Landlock read/execute rules | not covered |
| Records the blocked attempt | yes | **no, see below** | **no, same gap** |

## The gap this test found

When the kernel blocks a program under `--confine`, the attempt never reaches
the relay, so **nothing is written to the log**. `confined.jsonl` above has 5
records and `network blocked: 0`.

For a buyer that is half the product: the action was stopped, but the record
does not show that somebody tried. The fix is to give the confined process a
resolver that answers only allowlisted names and logs every lookup. Then
`example.com: could not resolve` becomes a row an auditor can read.

Until that exists, this page says so, and the site says so.

## Reproduce it

Any Linux machine with unprivileged user namespaces:

```
unshare -rn true       # no error means the kernel allows it
```

Then run the three commands above. No root, no config file changes.

## What is not tested by us

- macOS seatbelt: the profile text is tested on Linux, and the code is built in
  CI on macOS, but we have not run a bypass attempt on real Mac hardware.
- Windows: no native build. WSL2 only.
- Kernel block logging: does not exist yet, as described above.
