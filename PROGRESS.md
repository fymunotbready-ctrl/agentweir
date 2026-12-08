# PROGRESS

One line per completed task. Append only.

- 2026-12-06: Build harness installed (AGENTWEIR_BUILD.md, TASKS.md, PROGRESS.md). Loop started.
- 2026-12-06: Phase 1 done (positioning sentence, What-it-does-NOT-do box, wording guard test passes).
- 2026-12-06: Phase 2 done (email/password login + rate limit, API keys, .env.example, DEPLOY.md, smoke script; compose-up blocked: no Docker).
- 2026-12-06: Phase 3 done (presets, wrap, auto-push opt-in, fake-agent test 5/5, Node-fetch warning). make test passes.
- 2026-12-06: Phase 4 done (evidence command + HTML/PDF-printable report, FAILED banner on tamper, /reports page, 9 tests pass).
- 2026-12-06: Phase 5 done (approval reasons + count + audit alert, metadata-IP alert severity, webhook env, alerts test, VERIFIED.md updated).
- 2026-12-06: Phase 6 done (macOS tested-notes, WSL2 marked untested, agent-evidence action).
- 2026-12-06: Phase 7 done (threat model review-ready + assumptions, REVIEW_PACKAGE.md, stress 293/7 ASan + 300/0 TSan, confine-tsan 48/0, fuzz passed).
- 2026-12-06: Phase 8 done (DEMO_SCRIPT.md, demo data refreshed, FINAL_REPORT.md written).
- 2026-12-08: Landing page moved to `site/` so GitHub Pages cannot serve `docs/` (business, pricing, competitor docs); LAUNCH.md Pages steps updated to `/site` with an explicit warning. `make test` green: 298 checks.
- 2026-12-08: Gap 4.4 built: `policy keygen`/`sign`/`verify`/`diff` with Ed25519 (TweetNaCl subset in `src/ed25519.hpp`, RFC 8032 vectors in `selftest`), canonical one-line bundles whose embedded policy is re-parsed fail-closed, and a semantic diff; a bundle edited after signing exits 1 naming the field — tests/test_policy_bundle.py 47/47, added to `make test` (345 checks total).
- 2026-12-08: Gap 4.1 built: `agentweir evidence LOG --bundle ZIP` writes the log, rotated segments, checkpoint, report and `tools/verify_bundle.py` into a store-only zip; standalone verifier tested (tamper, truncation, no-checkpoint exit 3, signed checkpoint, rotation, count/head agreement) — tests/test_evidence.py 51/51, added to `make test`.
- 2026-12-08: `policy verify` exits 3 with `UNPROVEN` for an unsigned policy bundle instead of 0, so a CI step cannot mistake an unsigned bundle for a verified one; tests/test_policy_bundle.py 49/49 (347 checks in `make test`).
- 2026-12-08: `agentweir gate LOG --policy P [--summary FILE]` (gap 9.5) exits 0 only for a log that verifies and matches the policy, 1 on policy findings, 2 on unreadable input, 3 when the log itself fails verification; `actions/agent-gate` prints the findings to the job summary, `examples/gate/` holds two fixture logs and `ci.yml` gates both. tests/test_gate.py 63/63 (410 checks in `make test`).
- 2026-12-08: Gap 9.3 built: `agentweir timeline LOG [--json] [--session ID]` gives one ordered view per session with two edge kinds - `connection` (a net.connect and the net.close with the same proxy conn id, `recorded`) and `step` (the records after a tool.call in that session, `inferred` from order) - refuses an unverified log with exit 3, and prints byte-identical JSON with no clock, path or locale in it; `docs/timeline.schema.json` is the published schema, `examples/timeline/` the hand-built fixture plus golden document. tests/test_timeline.py 68/68 (478 checks in `make test`).
- 2026-12-08: `gate` now takes a signed policy bundle (`--policy BUNDLE --pub KEYFILE`, `--require-signed`), verified with the same code as `policy verify`; unsigned, edited or wrongly signed exits 3 (`UNPROVEN`) with no verdict, and the run prints the bundle name and digest it applied - tests/test_gate.py 90/90. Fixed the `init` templates, which emitted `deny_methods`, a comma-separated `deny_tool` and `allow = host:443`, all rejected by the parser - tests/test_init_templates.py 68/68 generates every preset and template and parses each file as written and with every example line uncommented (573 checks in `make test`).
