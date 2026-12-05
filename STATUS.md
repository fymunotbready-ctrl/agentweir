# STATUS

Last audited: 2026-12-05 (branch `freebuff/425e80901d6c6861929fbac1`).

## Current milestone
M3 (supervisor) — deterministic hall monitor, labelled evaluation (`tools/hall_eval.py`) and read-only advisory LLM reviewer done, with mocked tests and input hardening. A live provider call is unverified (no API key configured). M4/M5 largely done. M6 blocked on target-framework list.

## Verified builds and tests (run this audit)
- `make` (release build): PASS.
- `make test` (ASan/UBSan): 76 + 37 + 86 + 48 = 247 passed, 0 failed, 0 skipped, plus `tests/test_hall_eval.py`, `tests/test_demo.py` (18/18 checks) and `tests/test_install.sh` (38/38 checks).
- `tests/test_demo.py ./agentweir` (first-run path: selftest, init, demo self-checks, audit, verify, installer flags): 18/18 checks passed.
- `tests/test_install.sh ./agentweir` (install.sh end to end with no published release: a locally built release tarball and `SHA256SUMS` served over HTTP, latest tag with `--demo`, tampered checksum, pinned `AGENTWEIR_VERSION`, piped stdin form, unsupported OS/CPU, a `SHA256SUMS` without this asset, an archive with no binary, a binary whose version works but whose demo fails, a bare `AGENTWEIR_VERSION`, the `cp` fallback when `install(1)` is missing, a missing release asset, and a non-archive asset): 38/38 checks passed.
- `make confine-tsan`: PASS (48/48, 0 skipped in this environment).
- Cloud API tests (`DATABASE_URL=sqlite:///./test.db SECRET_KEY=test pytest`): 36 passed (16 base + 7 reviewer + 13 hardening/bounding, including empty-session, duplicate-seq and non-contiguous-seq cases).
- Cloud web build (`npm run build`): PASS (9 static pages).
- `examples/redteam/run.py ./agentweir`: 6/6 passed.
- `tests/test_agenttrace.py`: 7/7 passed.
- `examples/fictional-agent/run_demo.sh`: PASS (14 records, chain valid).
- `make stress`: PASS (300 concurrent connections, 500 records, chain valid, no sanitizer reports) under ASan and TSan.

## Done
- C++ core: policy engine, proxy, confinement (Linux), audit log, redaction, capture, MCP proxy, questionnaire autopilot.
- M1: `agentweir init`, `demo`, `audit`; getting-started 10-min path; CI smoke job. Verified demo passes.
- M2: 6 policy templates, `init --template`, `policy check`, `policy explain`; tests pass.
- M3 (partial): deterministic `hall` command, cloud `/hall` endpoint, red-team lab. Terminal approval flow + e2e timeout-default-deny test. Offline labelled evaluation added: `tools/hall_eval.py` computes category precision and event-level recall (missed violations) over `expected_violation` labels (10-event labelled set: 4 category TP, 1 category FP, 6 labelled violations, 2 missed). Read-only advisory LLM trace reviewer added (cloud `/sessions/{id}/review`, `app/llm_reviewer.py`) with mocked tests; cannot loosen rules or grant permissions. Reviewer input is bounded (newest 200 events; 200-char text fields; 1,000-char event data; 60,000-char prompt; 100,000-char model response; output capped at 20 findings / 500-char descriptions / 1,000-char summary) with untrusted-content handling: C0-C1 control, zero-width and bidi characters stripped, `<trace_data>` delimiters neutralized, an explicit untrusted-data system prompt, and finding seqs filtered to seqs actually included. The endpoint also bounds the database read: it counts the session's events and selects only the newest `MAX_EVENTS`, so `trace: {event_count, included_events, truncated}` reports the true total without loading the whole session.
- M4: dashboard timeline + filters (search, agent, outcome, date), JSON/CSV export, public read-only demo mode with seeded data.
- M5 (first run): `install.sh --demo` installs a checksum-verified release and runs the demo; the installer prints an `export PATH=...` line when `$PREFIX/bin` is not on `PATH`. `agentweir demo` now produces deterministic evidence (blocked connection, file created, pre-existing file deleted, self-reported `emit` event, redacted fake token) and checks its own log, printing `DEMO OK: 6/6` or `MISSING ...` with a non-zero exit. README and getting-started document the one command.
- M5: GitHub OAuth state+PKCE; roles enforced on org policies, alerts, approvals, member role changes; role tests.
- Cloud API: auth/orgs/sessions/policies/alerts/billing, plan gating, org summary, upload, server-side chain linkage check.
- Cloud web: dashboard, policies editor, orgs, approvals, sessions.
- AgentTrace module: 7 tests pass.
- Docs: README, SECURITY.md, threat model (draft), getting-started, capture, log-threat-model, macos-confinement, billing-sso-scim, etc.
- Install: install.sh, Dockerfile, Homebrew formula (unpublished), GitHub Action scanner.

## Partial
- M3: LLM reviewer over traces implemented as read-only advisory endpoint (cloud) with mocked tests; deterministic rules remain authoritative. Only mocked LLM calls are exercised.
- M3: labelled evaluation of missed violations / false alarms implemented offline (`tools/hall_eval.py`).
- M4: per-session report now includes plain-language narrative plus flagged event seqs/links (host/summary tables retained).
- M7: release dry run, dependency report, known limits present but not validated.
- M8: Stripe/health/logs/backups not implemented (scaffold/docs only).
- M9: threat model is draft; independent review pending.

## Blocked (human)
- GitHub OAuth app creation.
- Homebrew tap repo + token.
- Hosting / deployment target.
- Independent security review.
- Target framework list for M6.
- Real billing provider wiring (Stripe keys).

## Missing
- Live (non-mocked) LLM reviewer run against a real provider; only mocked calls are tested (no API key configured).
- Labelled test set + metrics for hall monitor.
- macOS/Windows confinement (Linux only).
- HTTPS content inspection (host/port only).

## Known gaps / honest limits
- Cloud test count is 36, measured in this audit; earlier counts in this file were wrong.
- Reviewer size limits bound the prompt/model response and the database read (newest `MAX_EVENTS` events + a count); they are not a security guarantee.
- Prompt-injection handling is defense-in-depth, not a guarantee; review output stays advisory and deterministic rules remain authoritative.
- `verify_hash_chain` in cloud trusts client hashes and checks linkage only (does not recompute).
- `--confine` requires unprivileged user namespaces; not available everywhere.
- Redaction is pattern matching, not a guarantee.
- No independent security review has occurred.