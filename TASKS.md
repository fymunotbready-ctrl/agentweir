# TASKS

Source of truth: AGENTWEIR_BUILD.md Section 6. Re-read this file and PROGRESS.md at the start of every loop.

## Phase 1: Positioning cleanup
- [x] 1.1 Rewrite README top section and `docs/POSITIONING.md` around the positioning sentence. Move MCP, SDK and scanner features below the fold.
- [x] 1.2 Add a "What this does NOT do" box to README (already in docs; surface it)
- [x] 1.3 Grep for overclaims ("secure", "safe", "protects", "compliant") and fix wording; add a test that fails if banned phrases appear in README/UI

## Phase 2: Dashboard usable without OAuth (OAuth is human-blocked)
- [x] 2.1 Add email+password or invite-token login to the cloud API (hashed passwords, rate limits), keep GitHub OAuth as optional
- [x] 2.2 Org creation + API key for `agentweir push`, tested end to end
- [x] 2.3 Dockerfile for api and web, `docker-compose.yml`, `.env.example`, `docs/DEPLOY.md` (Fly.io/Render/VPS)
- [x] 2.4 Smoke script: compose up, push demo log, fetch session from API, verify chain linkage (verified via CI run #61 on ubuntu-latest)

## Phase 3: Wrap a real agent in one command
- [x] 3.1 Policy presets: `agentweir init --preset claude-code|codex|cursor|generic` with the hosts each tool legitimately needs (package registries, git hosts, model APIs). Mark every host list "starting point, review it".
- [x] 3.2 `agentweir wrap -- <agent command>`: monitor-mode first run, then `suggest` to propose an allowlist, then enforce
- [x] 3.3 Auto-push to dashboard after a session when an API key is configured (opt-in, never default)
- [x] 3.4 Test the whole flow with a scripted fake agent that makes allowed, blocked and private-address requests
- [x] 3.5 Try the Node built-in fetch bypass case; make `wrap` warn clearly and recommend `--confine` on Linux/Docker

## Phase 4: Evidence report (the thing a buyer actually wants)
- [x] 4.1 `agentweir evidence <log> --out report.html`: period, agents, hosts contacted, blocked attempts with reasons, human approvals, files changed, chain-verification result, confidence-level breakdown (enforced vs observed vs best_effort)
- [x] 4.2 Print-friendly CSS so the browser can save it as PDF
- [x] 4.3 Add a limitations section to every report generated automatically (what the log can and cannot prove)
- [x] 4.4 Dashboard page that renders the same report per session or per date range
- [x] 4.5 Tests: golden-file test for the report; tampered log produces a visible FAILED banner

## Phase 5: Approvals and alerts that feel real
- [x] 5.1 Approval inbox polish: pending count, approve/deny with reason, audit entry for each decision
- [x] 5.2 Alert rules (blocked metadata-IP attempt, new host first seen, secret pattern redacted) with webhook/email via env config; stub-server tests
- [ ] 5.3 Hall monitor precision/recall: BLOCKED. The rule output has tests (a flagged log, a clean log, and the follow daemon in `tests/test_agentweir.py`), but there is no labelled eval set, so precision and recall are not measured. `docs/VERIFIED.md` states that; no number is claimed.

## Phase 6: Platform honesty and reach
- [x] 6.1 macOS: run what can actually be run; document precisely what was and was not tested
- [x] 6.2 Windows: WSL2 instructions marked untested unless you can test them
- [x] 6.3 GitHub Action: add a mode that uploads the evidence report as a build artifact

## Phase 7: Review readiness
- [x] 7.1 Finalize `docs/threat-model.md` (move from draft to review-ready; list assumptions)
- [x] 7.2 `docs/REVIEW_PACKAGE.md`: architecture, trust boundaries, how to build/run tests, fuzz targets, known limits, scoped questions for a reviewer
- [x] 7.3 Run `make stress`, `make confine-tsan` and the fuzzers; record outputs

## Phase 8: Demo and final
- [x] 8.1 `docs/DEMO_SCRIPT.md`: 2-minute script (run agent, show a blocked exfil attempt, show evidence report, show tamper detection)
- [x] 8.2 Seeded public demo mode refreshed with realistic coding-agent sessions
- [x] 8.3 Fresh clone, full test run, compose up, run the demo script end to end, record results (verified via CI run #61: build-test all OS, smoke-compose, scanner, getting-started all green)
- [x] 8.4 Write `FINAL_REPORT.md`

## Phase 9: Commercial gaps (from `docs/ZENITY_AND_GAPS.md`)
- [x] 9.1 Offline-verifiable evidence bundle: `evidence LOG --bundle ZIP` with `verify.py` and a matching `verify.js`, README, and 130 checks
- [x] 9.2 Enforcement that does not depend on the agent cooperating (macOS seatbelt) — macOS arm64 CI runs `run --confine` and shows a direct socket to 1.1.1.1 denied, a proxied request working, and one `net.confine` record with `confidence: enforced` before `proc.exec` (`tests/test_macos_confine.py`). The profile text is also checked on Linux. macOS arm64 (`macos-latest`) and Intel (`macos-15-intel`) both pass the seatbelt check; CI run 48532435367 on commit `4f3ba57`. The full macOS suite is informational and failed on Intel at `8d12a20`; see `BLOCKED.md`. Not covered: macOS versions other than the runners; see `docs/macos-confinement.md`
- [x] 9.3 Local step-level timeline with causal links (`timeline --json`, 68 checks, published schema in `docs/timeline.schema.json`)
- [x] 9.4 Signed, diffable policy bundles (`policy keygen` / `sign` / `verify` / `diff`, Ed25519, 47 checks)
- [x] 9.5 Evidence as a merge blocker (`gate LOG --policy P` as a CI step)
