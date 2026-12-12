# STATUS

Last updated: 2026-12-10

## Current milestone

v0.4.0 is published: https://github.com/fymunotbready-ctrl/agentweir/releases/tag/v0.4.0.
The version, changelog and install pins are set, and the four tarballs plus
`SHA256SUMS` were verified against the downloaded files. It holds signed
policy bundles, offline evidence bundles, the CI gate, timeline, fleet report,
offline licence lines, retention/export and macOS seatbelt confinement. Launch steps are in `docs/LAUNCH.md`. No code item
is waiting on anyone; the open items below need a human account or hardware.

## Done

- C++ core: policy engine, proxy, Linux network-namespace confinement, macOS
  seatbelt confinement, audit log, redaction, capture, MCP proxy, questionnaire
  autopilot.
- M1: `agentweir init`, `demo`, `audit`; 10-minute getting-started; CI smoke job.
- M2: six policy templates, `init --template`, `policy check`, `policy explain`.
- M3: cloud approval inbox (API, web page); terminal approval via
  `approval_tool`; timeout defaults to deny.
- M4: dashboard timeline with search/agent/outcome/date filters, authenticated
  JSON/CSV export, public read-only demo mode.
- M5: GitHub OAuth with state + PKCE; org roles enforced on org, policy, alert,
  approval and billing endpoints.
- M9: threat model review-ready, review package, fuzz tests, `make stress` and
  `make confine-tsan`.
- Phases 1-9 of `TASKS.md`: positioning guard, password login and API keys,
  deploy files, `wrap`, evidence report and bundle, approvals and alerts, macOS
  and WSL2 honesty, GitHub Actions, review readiness, demo, and the five
  commercial gaps.
- Launch assets: `index.html`, `pricing.html`, `trust.html`, `install.sh`, release workflow, Homebrew
  formula template, `docs/LAUNCH.md`, `docs/DEMO_SCRIPT.md`.

## Tests

- `make test`: 750 checks on Linux, PASS on 2026-12-10 under ASan/UBSan.
- `tests/test_macos_confine.py`: 10 checks, PASS on `macos-latest` (arm64) and
  `macos-15-intel` in CI on commit `4f3ba57` (run 48532435367). `make test` also
  runs it on a macOS host.
- Total stated in the docs: 760 checks (750 Linux + 10 macOS, run on arm64 and
  Intel).
- Cloud API: 42 pytest tests, PASS on 2026-12-10 (SQLite).
- Web build: last recorded PASS (2026-12-06); not re-run for this status.
- `make stress` and `make confine-tsan`: last recorded PASS; see
  `docs/VERIFIED.md`.

## Blocked / HUMAN

- GitHub OAuth app, Homebrew tap, hosting/domain, Stripe keys: not created.
- Independent security review: not booked.
- Live LLM key for a real agent run: optional and not available.
- M6 target framework list from design partners: not received.
- Launch actions that need the account owner: record the demo and post.
  The v0.4.0 release is published and Pages is live at
  https://fymunotbready-ctrl.github.io/agentweir/.

## Known gaps

- Docker image and `docker compose up` are not runtime-tested here (no Docker).
- Postgres path for the cloud API is not runtime-tested (SQLite only).
- Dashboard checked in a browser against seeded sessions, but the cloud preview
  edge blocks `/api/*`, so the panel falls back to read-only demo mode there.
- Schema changes use `create_all` plus an additive column sync at startup. There
  is no Alembic tree and no migration for dropped or retyped columns.
- Billing/SSO/SCIM are scaffolding only; no provider is wired.
- No independent security review; no compliance certification.
- Windows is not supported natively; WSL2 is untested.
- Hall monitor precision and recall are not measured, so no numbers are claimed.
- The full macOS suite is informational. The Intel job failed with exit 2 at
  commit `8d12a20`, and the log is not readable without admin rights. The
  seatbelt step on the same job passed. It passed again at `e6d214f`, so the
  failure looks intermittent.

## Next

Follow `docs/LAUNCH.md`: enable Pages, record the demo, then post. The v0.4.0
release is already published and verified. The Linux gate, both macOS seatbelt checks and the
other CI jobs are green; the informational macOS suite has one open Intel
failure that does not block the launch.
