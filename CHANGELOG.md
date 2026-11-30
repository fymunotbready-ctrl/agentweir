# Changelog

## Unreleased
- `agentweir mcp-proxy -- MCP-SERVER`: relays MCP over stdio, records every `tools/call` (tool name, argument hash, redacted preview) and `resources/read`, and enforces `deny_tool` names from the policy. Malformed, oversized and non-UTF-8 messages are logged and handled explicitly, never silently passed on in enforce mode.
- `agentweir run --watch DIR`: records `proc.exec`/`proc.exit` and, with `--watch`, the files a command creates, edits or deletes (path, size, SHA-256; contents are never stored). Symlinks are recorded but not followed, large files are recorded by size only, and an incomplete capture is marked.
- `agentweir emit` plus Python (`sdk/python`) and Node (`sdk/node`) SDKs: the agent can add its own events to the same chain. Emitted records are always `layer: emit`, `confidence: best_effort`; the log's identity fields cannot be set from a payload, and `net.*` types cannot be emitted.
- One chain, several writers: every append takes a lock, verifies the tail and continues the chain, so a proxy, an MCP proxy and concurrent SDK emitters share one verifiable log. Readers take a shared lock so a record mid-write is not mistaken for tampering.
- `docs/capture.md`: what each capture layer sees, the confidence label it earns, and its blind spots. `examples/fictional-agent/` is an end-to-end demo that writes one chain from three processes and verifies it.
- Event log v2: one hash chain for every event type, with `v`, `seq`, `id`, `session`, `agent`, `type`, `layer`, `confidence`, `decision`, `rule`, `prev`, `hash`. `seq` is global and continues across rotated files.
- Secret redaction before anything is written; the same secret always maps to the same `[REDACTED:<hash prefix>]` marker.
- Log rotation (`--rotate-bytes`, `--keep`) with `verify` walking the rotated files in order.
- Signed checkpoints (`agentweir checkpoint LOG --key FILE`) so truncation and whole-chain rewrites are detectable; `verify` checks the checkpoint when one exists.
- `agentweir redact [--check]`, and a threat model for the log in `docs/log-threat-model.md`.
- Connection threads no longer swallow exceptions silently: a dropped connection and its missing event now print an error.
- `install.sh`: one-command install of a release binary that verifies the published SHA-256 checksum and refuses to install on a mismatch.
- Release builds now cover Linux x86_64, Linux arm64 and macOS arm64, and fail if the binary's reported version does not match the tag.
- `agentweir version` is set from the build (`make VERSION=...`); it no longer reports a stale hardcoded 0.2.0 (the v0.2.1 and v0.2.2 releases both shipped a binary claiming 0.2.0).
- `make tsan` and `make stress` targets, so the documented stress test is reproducible; CI runs it.
- Homebrew formula renders from a template per tag (`scripts/render-homebrew-formula.sh`) instead of carrying a dead URL.
- README: real repository URLs, correct install paths, corrected test count.

## 0.2.0
- `report` and `suggest` commands: summarize a log and draft an allowlist from observed traffic.
- Blocked connections now print a visible notice; close records keep the true decision.
- `version` command, `make STATIC=1`, Dockerfile, Docker Compose enforcement example.
- GitHub Action for the config scanner, CI on Linux and macOS, release workflow with checksums.

## 0.1.0
- First prototype: allowlist proxy, private-address blocking, hash-chained audit log, `run`/`proxy`/`check`/`verify`.
