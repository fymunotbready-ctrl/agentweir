# What is verified (Stage 6)

Verified:
- Policy engine, proxy, audit chain, redaction: 76 + 48 tests under ASan/UBSan.
- 300 concurrent connections benchmark (0.81s).
- Red-team harness 6/6.
- Confined TSan 40 checks.
- Cloud API: 12 pytest.
- Web build: passes.

Not verified:
- Independent security review: not done.
- Real macOS hardware: not tested.
- Docker quickstart runtime: not tested (Docker unavailable here).
- Customer results: none yet (no customers).
- Performance beyond benchmark numbers above.

No claim of secure/certified/compliant.
