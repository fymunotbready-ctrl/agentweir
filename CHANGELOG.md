# Changelog

## Unreleased
- CI regenerates the timeline document from `examples/timeline/audit.jsonl` on `macos-latest` and `macos-15-intel` and fails the run, printing the diff, when it is not byte-identical to the golden file, so the "same bytes on every platform" part of gap 9.3's acceptance test is executed on macOS instead of being claimed.
- `agentweir timeline LOG [--json] [--session ID]`: one ordered view of a verified log per session, with the causal edges the records support. `connection` edges (a `net.connect` and the `net.close` with the same proxy connection id) are recorded facts; `step` edges (the records following a `tool.call` in that session before the next one) are inferred from order and labelled `inferred`, because the log carries no parent pointer. A log that fails its own verification is refused with exit 3 rather than drawn, since a graph from a rewritten chain would be a claim, not a record; 2 covers usage or an unreadable log. The output holds only record values in a fixed key order, with no clock reading, no absolute path and no locale-dependent formatting, so the same log yields byte-identical JSON.
- `docs/timeline.schema.json`: published JSON Schema for `timeline --json`, validated by the tests with a small validator that fails on a schema keyword it does not understand. `examples/timeline/` holds a hand-built two-session fixture and the golden document, compared byte for byte. `tests/test_timeline.py` (68 checks) is part of `make test`, now 478 checks.
- `agentweir gate LOG --policy P [--summary FILE]`, the evidence log as a CI merge blocker. It exits 0 only when the log verifies and nothing in it contradicts the policy, 1 on policy findings (unexpected host or port, denied method, denied tool, a record the proxy marked blocked, a large write, a `best_effort` record), 2 on usage or unreadable input, and 3 when the log fails its own verification - 3 is not a pass and not a policy verdict, because nothing can be judged from an untrustworthy log. `--summary` appends a markdown section with the offending records for `$GITHUB_STEP_SUMMARY`.
- `actions/agent-gate/action.yml`: composite wrapper that annotates the failure and re-raises the gate's exit code; `examples/gate/` has a passing and a failing fixture log, both gated by a new `gate` job in `ci.yml`.
- `tests/test_gate.py` (63 checks) builds its logs in Python, hashing each record the way the C++ writer does, so the gate is checked against a chain the binary did not write; one check uses the real proxy and one the real `emit` path.
- Signed, diffable policy bundles: `policy keygen`, `policy sign`, `policy verify` and `policy diff`. A bundle is one canonical JSON line holding the exact policy bytes, their SHA-256, and an Ed25519 signature over the digest, the bundle name and the creation time. Verification needs only the bundle and the signer's public key - no server, no shared secret and no agentweir build. The embedded policy is re-parsed with the same fail-closed rules as a file on disk. A bundle edited after signing exits 1 and names the field: a changed policy fails on `sha256`, a changed timestamp or signature on the signature. Unsigned bundles detect accidental edits only and say so: `policy verify` exits 3 and prints `UNPROVEN` for them, so a CI step cannot read an unsigned bundle as verified. Exit codes are 0 (signed and intact), 1 (failed or edited), 2 (usage) and 3 (unproven).
- `policy diff OLD NEW` compares meaning rather than formatting (mode, allow, ports, private hosts, denied methods, denied tools, approval tools) and exits 1 on any change, 0 when only comments or order differ. `policy diff` accepts bundles or plain policy files.
- Ed25519 is a subset of TweetNaCl (public domain) kept in `src/ed25519.hpp`; the unused Salsa20, Poly1305 and crypto_box code is not shipped. `agentweir selftest` now also runs the three RFC 8032 section 7.1 vectors, including rejection of an edited signature.
- `policy` is dispatched before the shared option parser, so its subcommands can take options (`--out`, `--key`, `--pub`) without "unknown option".
- `tests/test_policy_bundle.py` (49 checks) and `tests/test_gate.py` (63 checks) are part of `make test`, which is now 410 checks.

## 0.3.0
- `agentweir run --confine` (Linux): kernel-enforced network confinement. The command runs in a new user and network namespace whose only interface is loopback; a relay there forwards each accepted connection to the proxy over `SCM_RIGHTS`, so policy, logging and capture are unchanged. Direct `connect()` calls - raw sockets, DNS, libraries that ignore proxy settings - fail in the kernel with `ENETUNREACH`, including connections to the host's own loopback. The log gains one `net.confine` record (`layer: net`, `confidence: enforced`) before the command starts. If the kernel refuses user namespaces, the run exits 2 and nothing is started; there is no silent fallback.
- What `--confine` does not do is documented rather than glossed over: files, processes and filesystem Unix sockets are shared with the host, the command is uid 0 inside its namespace, and a command that kills its relay loses the network but cannot regain it.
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
