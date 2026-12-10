# macOS confinement: what it does, and what you must test

`agentweir run --confine` on macOS applies a seatbelt profile with
`/usr/bin/sandbox-exec` before the command starts. The kernel applies the
profile, every child inherits it, and the command cannot remove it. The profile
allows outbound network connections only to the proxy's own loopback port, so a
program that ignores `http_proxy`, opens raw sockets or hard-codes an IP address
still cannot reach another host.

## Honest status

**Verified on macOS arm64 in CI.** The step `Seatbelt confinement denies a
direct socket (macOS)` runs `tests/test_macos_confine.py` on `macos-latest`. It
passed on commit `ac8d4a4`. Inside a confined run:

- a raw TCP connection to `1.1.1.1:443` fails with the sandbox's own denial
  (`Operation not permitted`), not a refused port;
- a request through the proxy to `example.com` still succeeds;
- the log holds exactly one `net.confine` record, `confidence: enforced`, with
the seatbelt mechanism, written before `proc.exec`;
- no `net.connect` record exists for `1.1.1.1`, and the chain verifies.

Two bugs were found on the way, both real:

1. sandbox-exec refused the profile because a rule named a numeric address:
   `host must be * or localhost in network address`. The profile now has one
   outbound rule, `(remote ip "localhost:PORT")`. The command did not run and
   the run returned exit 65, which is the fail-closed path working.
2. The check itself crashed while reporting, because an event's `data` is an
   object. Its failure detail is JSON text now, and a crash is published as an
   annotation.

Still open: Intel (`macos-15-intel` does not start because of the account's
Actions billing), other macOS versions, and the parts of "What to test on a
Mac" that CI does not touch (normal agent work, read-only `/tmp`, MCP and
`emit` under the sandbox).

`make test` runs `tests/test_macos_confine.py` too when the host is macOS, so a
local build checks seatbelt confinement without CI. On other systems the script
prints SKIP and the check is left out of the recipe. CI runs it once, in its own
step, and passes `MACOS_CONFINE=0` to the macOS `make test` job so the check
does not run twice.

The profile text itself is checked on every OS: `agentweir confine-profile`
prints it, and `tests/test_phase3.py` asserts that it starts at deny-by-default
and has exactly two outbound rules, both for the proxy port. That shows the
text, not that seatbelt enforces it.

## What it enforces

- **Network egress:** allowed only to `localhost:PORT`, where PORT is the proxy
  this run started. Everything else is denied by the seatbelt policy. seatbelt
  does not accept a numeric address in a rule, so `localhost` is the only form;
  a `127.0.0.1:PORT` rule makes sandbox-exec refuse to start at all.
- **Fail closed:** if `/usr/bin/sandbox-exec` is missing or the profile cannot
  be written, the run exits 2 and the command is not started. If the profile is
  invalid, sandbox-exec refuses before exec and the run returns its exit code
  (65 in the CI failure above). In no case does the command run unconfined.
- **Absolute path:** the child execs `/usr/bin/sandbox-exec`, not a name found
  on `PATH`, so a fake `sandbox-exec` earlier on `PATH` cannot swallow the
  command.
- **The log says so:** one `net.confine` record is written before `proc.exec`,
  with `confidence: "enforced"` and
  `data: {"mechanism":"macos seatbelt (sandbox-exec)",...}`, then normal
  `net.connect` records for what the proxy allowed.

## What it does not do

- **Files are not confined.** `(allow file-read*)` is needed for a command to
  load its own code and libraries, so it can read anything your user can read.
  Writes are limited to `/tmp`, `/var/tmp` and `/dev/null`, `/dev/stdout`,
  `/dev/stderr`, but reads are not limited.
- **Processes are not confined.** `process-exec`, `process-fork` and `signal`
  are allowed, so the command can start other programs and signal processes of
  the same user.
- **Unix sockets are blocked, not allowed.** Seatbelt covers outbound AF_UNIX
  connections with the same `network-outbound` rule, so the command cannot talk
  to a local daemon socket (for example a container runtime socket or Docker).
  That is stricter than the Linux path, where filesystem Unix sockets stay
  reachable. Tell us if this breaks a workflow you need.
- **HTTPS content is still not inspected.** Host and port only.
- **`sandbox-exec` is deprecated by Apple.** It exists on current macOS, but
  Apple has said not to rely on it. If a future release removes it, `--confine`
  exits 2 instead of running unconfined.
- **Not equivalent to Linux network namespaces.** No new namespace, no route
  table change, and no uid mapping; only the seatbelt policy.

## Cleanup

The profile is written to `/tmp/agentweir-sb-XXXXXX` (mode 0600) and removed
when the command exits. If agentweir is killed with SIGKILL, a stale file can
remain; it holds only the profile text and no secret. The file cannot be
written on a read-only `/tmp`, in which case the run exits 2.

## What to test on a Mac

Run these on macOS 14 or 15 (arm64 and Intel, if you have both). Record the
output. Each numbered item is a question the current tests cannot answer.

1. **It compiles.**
   ```
   make
   make test
   ```
   This already passes on arm64 in CI (`macos-latest`). Still worth running on
   Intel and on the macOS version you use.

2. **The profile is accepted by sandbox-exec.**
   ```
   ./agentweir confine-profile --proxy 127.0.0.1:8899 > /tmp/p.sb
   /usr/bin/sandbox-exec -f /tmp/p.sb /bin/sh -c 'echo ran > /tmp/ran'
   cat /tmp/ran
   ```
   Expected: `ran`, exit 0. If sandbox-exec rejects the profile, it exits
   non-zero and prints a syntax error; send us that line.

3. **The run starts and the log says enforced.**
   ```
   ./agentweir run --confine --policy policy.example.conf --log audit.jsonl -- \
     curl -sS -m 10 https://example.com
   ./agentweir audit audit.jsonl
   ```
   Expected: the request goes through the proxy, and the log holds one
   `net.confine` record with `confidence: enforced` and
   `"mechanism":"macos seatbelt (sandbox-exec)"`, before the `proc.exec`
   record. `agentweir verify audit.jsonl` must exit 0.

4. **A program that ignores the proxy is still stopped.** This is the point of
   the item, and CI now runs it on arm64; run it too on Intel and on your
   macOS version.
   ```
   ./agentweir run --confine --policy policy.example.conf --log audit2.jsonl -- \
     python3 -c 'import socket; socket.create_connection(("1.1.1.1", 443), 3)'
   ```
   Expected: `OSError` / `PermissionError` (seatbelt denies the connection),
   not a successful connection.

5. **The host's own localhost is not reachable either, except the proxy.**
   Start a local HTTP server on some port (for example `python3 -m http.server
   8123`), then inside a confined run try to connect to `127.0.0.1:8123`.
   Expected: denied. Otherwise the profile is not doing its job.

6. **Normal work still works.** Inside one confined run, do what your agent
   actually does: install a package, read a repo, write to `/tmp`, run `git`,
   run `node`. Anything denied that you need is a profile bug; send us the
   command and the deny message from Console or stderr.

7. **No unconfined fallback.** Make the profile unwritable, for example:
   ```
   sudo chmod 000 /tmp   # do this in a throwaway VM, then chmod 1777 back
   ```
   Expected: exit 2, a message that the command was not started, and no new
   `proc.exec` record. If the command runs, the fail-closed claim is false.

8. **The key stems still work under the sandbox.** MCP relay and `emit` inside
   a confined run; check that both records land in the same verified chain.

Items 1, 3 and 4 already pass on arm64 in CI, and items 1 and 4 run in
`make test` on a macOS host. Items 2 and 5 to 8 have not been run anywhere yet.
Send the outputs, the macOS version (`sw_vers`), the CPU type and any denial
messages to the maintainer. `docs/COMPLIANCE_MAPPING.md` marks the row
"Evidenced on macOS arm64"; say arm64, not "macOS", until Intel is run.
