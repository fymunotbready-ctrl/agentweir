# Security

agentweir is an early prototype and has not had an independent security review. Do not rely on it to protect anything valuable yet.

## Reporting a vulnerability
Please report security issues privately, not in a public issue: use the repository's **Security** tab, then **Report a vulnerability** (GitHub private vulnerability reporting). Include what you ran, what you expected, and what happened. Reports will be acknowledged as quickly as possible, and reporters will be credited if they wish.

## Known limits
See "What it does NOT do" in the README. In particular, the environment-variable mode is not a sandbox; the Docker Compose example in `examples/` is the stronger pattern.

`run --confine` (Linux) makes the *network* limit kernel-enforced with a user and
network namespace. It does not confine files, processes or filesystem Unix
sockets, it needs unprivileged user namespaces (or root), and a command that
kills its relay loses the network but cannot regain it. It is tested (40 checks
under ASan/UBSan and under ThreadSanitizer) but not audited.

No part of this project has been independently audited or certified, and nothing
here is a compliance or security certification (no SOC 2, ISO 27001, penetration
test or equivalent). If you need those for a launch, they are separate
engagements; the test suite is not a substitute.
