# Known limits — what AgentWeir does NOT protect against

- By default `run` relies on proxy env vars; programs that ignore them (e.g. Node's built-in fetch) bypass it. Use `--confine` on Linux, or on macOS arm64, for kernel enforcement.
- `--confine` covers network reachability only. Files, processes, signals, Unix sockets are shared.
- HTTPS content is not inspected: host/port only, not URLs, verbs, or bodies.
- IPv6 literals, user-info URLs, non-HTTP protocols are rejected, not supported.
- Audit log detects edits/deletions/reordering/removed rotated files, but someone with full write access can rebuild the chain or truncate unless a signed checkpoint is held elsewhere.
- `deny_tool`/`approval_tool` are name filters; a capability exposed under another name is not covered.
- `emit` records what the agent claims (best_effort), not evidence.
- Redaction is pattern matching, not a guarantee.
- macOS confinement uses `sandbox-exec` (deprecated by Apple), allows outbound only to the proxy's localhost port, and is checked on arm64 and Intel in CI. Other macOS versions are unrun. Files and processes are not confined. Docker is the stronger option.
- Not independently security reviewed.
- No compliance certification.
- Windows not supported (use WSL2, untested).
