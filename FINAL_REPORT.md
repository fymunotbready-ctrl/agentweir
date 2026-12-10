# FINAL_REPORT

## What works

- C++ core: policy engine, proxy, Linux network-namespace confinement, macOS
  seatbelt confinement, audit log, redaction, capture, MCP proxy, questionnaire
  autopilot.
- M1-M5, M9 and launch roadmap Stages 0-4/6/7.
- Phase 1: positioning cleanup and a wording guard test.
- Phase 2: email/password login with rate limits, API keys, deploy docs,
  `.env.example`, smoke script.
- Phase 3: policy presets, `wrap`, opt-in auto-push, Node-fetch warning,
  fake-agent test.
- Phase 4: `agentweir evidence` HTML report that prints its limits, a FAILED
  banner on tamper, and `/reports`.
- Phase 5: approval reasons, pending count, alert severity, webhook env.
- Phase 6: platform honesty docs, WSL2 instructions marked untested, evidence
  upload action.
- Phase 7: review-ready threat model, review package, stress and fuzz targets.
- Phase 8: `docs/DEMO_SCRIPT.md`, seeded demo data, landing page.
- Phase 9: offline evidence bundle with Python and Node verifiers, macOS
  seatbelt confinement, timeline, signed policy bundles, gate, fleet, licence,
  retention/export.

## What was tested

- `make test`: 750 checks on Linux, PASS on 2026-12-10 under ASan/UBSan.
- `tests/test_macos_confine.py`: 10 checks, PASS on `macos-latest` (arm64) and
  `macos-15-intel` in CI on commit `4f3ba57` (run 48532435367). A raw socket to
  1.1.1.1 was denied by the sandbox, a proxied request worked, one `net.confine`
  record said `confidence: enforced` before `proc.exec`, and the chain verified.
- Cloud API pytest: 42 passed on 2026-12-10 (SQLite).
- Web build: PASS on 2026-12-06; not re-run for this report.
- `make stress`, `make confine-tsan` and `make fuzz`: last recorded PASS; see
  `docs/VERIFIED.md`.
- Wording test, wrap test, evidence test and alert test: included in
  `make test`; PASS.

## What was NOT tested

- Docker image and `docker compose up` (no Docker in this environment).
- macOS versions other than the two CI runners (`macos-latest` and
  `macos-15-intel`).
- The full macOS suite is informational. The Intel job failed with exit 2 at
  commit `8d12a20`, and the job log is not readable without admin rights.
- Postgres path for the cloud API (SQLite only here).
- Windows and WSL2.
- A real coding agent against a live model API (no key).
- Independent security review (not done; no certification claims).
- Customer discovery or a paid pilot (none).

## Blocked

- Compose-up runtime verification needs a Docker-capable runner or a human.
- HUMAN items: next release tag and GitHub release, GitHub OAuth app, Homebrew
  tap and token, hosting/domain, security review, trademark, Stripe, the M6
  framework list, a live LLM key.
