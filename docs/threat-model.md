# Threat model (review-ready, pre-review)

This is a working threat model for agentweir. It is **not** an independent
security review and makes no compliance claims.

## Assets

- The audit log (JSONL) and its hash chain, plus any signed checkpoint.
- The allowlist policy, and the public key used to check a signed bundle.
- Secrets (API keys, tokens) that must not reach the log.
- Agent tool-call arguments, which may contain customer data.
- Cloud sessions, events and org membership, when the optional API is used.

## Trust boundaries

1. **Host OS / root.** Trusted. A root attacker on the host defeats every
   control here.
2. **The wrapped command.** Untrusted for network reachability. It may ignore
   proxy variables, open raw sockets or dial IP addresses; `--confine` blocks
   that in the kernel on Linux and with seatbelt on macOS. Files, processes and
   signals are not confined.
3. **The policy author.** Trusted to write a correct allowlist. agentweir checks
   syntax and fail-closed rules, not whether a host is appropriate for the job.
4. **The cloud API.** Trusted component. It enforces data isolation with auth
   and org membership. An operator who hosts it must protect its `SECRET_KEY`
   and database.
5. **The verifier.** `verify`, `verify.py` and `verify.js` assume the log and
   checkpoint files are the ones the writer produced. They do not need
   agentweir, but they do need an untampered verifier binary or script.

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| Command ignores proxy env vars | `--confine`: network namespace on Linux, seatbelt on macOS arm64 | Intel macOS and Windows unrun or unsupported |
| Command uses raw sockets or hard-coded IP | Same kernel or seatbelt rule; a direct `connect()` fails | Allowed proxy host can still relay data |
| DNS exfiltration through an allowed host | Host-level allowlist only | Subdomain and alias abuse possible |
| Log edit, deletion or reordering | Hash chain and rotation walk | A full rewrite with write access is not detected without a checkpoint |
| Truncation of the newest records | Signed checkpoint held elsewhere | A checkpoint that is itself rewritten cannot be detected offline |
| Shell injection in `push`/`pull` | `execvp` with an argv vector, no shell | None known |
| Org data leakage | `require_org_member` on org-scoped endpoints | A bug in a new endpoint |
| Upload denial of service | 25 MiB and 100k event caps | Memory use during parse |
| Confined grandchild pipe stall | Non-blocking drain and `FD_CLOEXEC` | Late grandchild output is not captured |
| Secret in a tool argument | Pattern redaction before write | Pattern gaps; see `KNOWN_LIMITS.md` |
| Renamed MCP tool | `deny_tool` name matching | A capability under a new name is not covered |
| Self-reported event | Labelled `best_effort`; `gate` treats it as a finding | The claim itself cannot be verified |

## Out of scope

- Filesystem, process and syscall sandboxing. `--confine` covers network
  reachability only.
- HTTPS content inspection. Host and port only.
- A malicious host or root attacker.
- Supply chain of the compiler, libc or release runner.
- Windows native support. WSL2 instructions exist but are untested.

## Assumptions

- The host OS and its root account are trusted.
- The operator writes the policy correctly. agentweir does not judge whether an
  allowlist is appropriate.
- On Linux, `--confine` needs unprivileged user namespaces or root. On macOS it
  needs `/usr/bin/sandbox-exec`, which Apple has deprecated.
- The hash chain detects edits, deletions, reordering and removed rotated files,
  but not a full rebuild or truncation without a checkpoint held elsewhere.
- HTTPS bodies are not inspected.
- No independent security review has occurred. This document scopes one.
