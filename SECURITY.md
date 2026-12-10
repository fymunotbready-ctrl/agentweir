# Security

## Status

agentweir is an early prototype (v0.4.0). It has **not** been independently
security-reviewed or audited. Do not rely on it to protect anything valuable
yet. Bug reports and honest feedback are welcome via GitHub issues.

## What agentweir claims (and does not)

- Records which hosts/ports a program connects to and the policy decision.
- In `enforce` mode, blocks connections to hosts not in the allowlist by
  answering the proxy CONNECT/HTTP request with a refusal.
- `run --confine` on Linux puts the command in a new user+network namespace
  whose only interface is loopback, so ignoring proxy settings, raw sockets or
  direct `connect()` fail in the kernel with `ENETUNREACH`. On Linux 5.13+ it
  also applies a best-effort Landlock policy that allows writes only in the
  current directory, /tmp and /dev (reads and execution work everywhere). A
  kernel without Landlock keeps network confinement only.
- `run --confine` on macOS applies a seatbelt profile through
  `/usr/bin/sandbox-exec` so outbound connections reach only the proxy port.
  This is checked on macOS arm64 and Intel in CI.

It does **not** claim to:

- Be a process or syscall sandbox. `--confine` confines network reachability
  always and, on Linux 5.13+, writes via best-effort Landlock. Files can still
  be read and executed everywhere.
- Inspect HTTPS content (it sees host:port, not payloads).
- Defend against a command that kills its own relay (it loses the network, it
  cannot regain it).
- Survive a malicious root on the host.
- Provide tamper-proof logs against an attacker who can rewrite the file
  (the hash chain detects accidental edits and reordering, not a determined
  attacker with file access).

## Telemetry

agentweir collects **no** telemetry. There is no phone-home, no usage
reporting, no analytics. The only network traffic it generates is the proxying
of the command it wraps, plus an optional `push`/`pull` to a user-configured
cloud endpoint.

## Supported versions

Security fixes are applied to the latest release on `main`. Older tags are
not patched.

## Reporting a vulnerability

Email fymunotbready@gmail.com with a description and reproduction steps.
Please do not open a public issue for an unpatched vulnerability. We aim to
acknowledge within 7 days.

## Known limitations / out of scope

- Windows (WSL) confinement is not implemented. macOS confinement is
  implemented and verified on arm64 and Intel; other macOS versions are unrun,
  and files and processes are not confined. See `docs/macos-confinement.md`.
- The cloud API stores audit logs server-side; treat the cloud as a trusted
  component and protect its `SECRET_KEY` and database.
- Policy files are parsed with a small hand-written parser; do not feed
  untrusted policy files to a privileged process.

## Hardening applied in code

- Shell injection: `push`/`pull` use `fork`+`execvp("curl", argv)`, never
  `std::system`.
- Uploads are size-capped (25 MiB) and event counts capped (100k).
- Org membership is enforced on every org-scoped endpoint.
- Host aggregation uses `decision == "deny"`, matching agentweir records.