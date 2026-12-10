# What is verified

Last updated: 2026-12-10.

## Verified by a command

- Policy engine, proxy, audit chain, redaction: included in `make test`, which
  passed 750 checks on Linux x86_64 under ASan/UBSan on 2026-12-10.
- macOS seatbelt confinement: `tests/test_macos_confine.py` (10 checks) passed on
  `macos-latest` (arm64) and `macos-15-intel` in CI on commit `4f3ba57` (run
  48532435367). A direct socket to 1.1.1.1 was denied, a proxied request worked,
  one `net.confine` record with `confidence: enforced` was written before
  `proc.exec`, and the chain verified.
- Evidence bundle: `make test` includes 130 checks. The shipped `verify.py` and
  `verify.js` both verify a bundle offline, detect tamper and truncation, and
  exit 3 for a bundle with no checkpoint.
- Policy bundles: 49 checks, including the RFC 8032 Ed25519 vectors in
  `agentweir selftest` and an unsigned bundle exiting 3 as unproven.
- Licence lines: 42 checks.
- Gate: 90 checks. Timeline: 68 checks. Fleet: 35 checks. Init templates: 68.
- Cloud API: 42 pytest tests passed on 2026-12-10 (SQLite).
- Web build: passed on 2026-12-06.
- Red-team harness: 6/6 scenarios passed (recorded in `PROGRESS.md`).
- Stress: 300 concurrent connections passed under TSan; ASan passed 300/300
  after the connection cap was raised. Confined path under TSan: 48 checks.
- Hall monitor precision and recall: **not measured**. The labelled eval set was
  not extended, so no number is claimed here.

## Not verified

- Independent security review: not done.
- macOS versions other than the two CI runners: no. CI covers arm64 and Intel
  on macOS 15 runners.
- The full macOS suite is informational. The Intel job failed with exit 2 at
  commit `8d12a20`. The job log returns 403 without admin rights, so the failing
  check is not known. The seatbelt step on the same job passed. The suite passed
  again at `e6d214f` (run 48541565156) on both macOS runners, so the failure
  looks intermittent.
- Docker quickstart and compose: not run (Docker is unavailable in the build
  environment).
- Postgres path for the cloud API: not run (SQLite only).
- Windows and WSL2: not run.
- Performance beyond the recorded benchmark numbers.
- Customer results: none; there are no customers yet.

No claim of secure, certified or compliant.
