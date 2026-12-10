# Review brief for an outside security reviewer (M9)

## Scope
AgentWeir C++ core (policy, proxy, confinement, audit log, redaction, capture, MCP proxy), cloud API, cloud web.

## Architecture
See docs/ARCHITECTURE_NOTES.md and docs/threat-model.md.

## Build
```
make
./agentweir selftest
make asan && ASAN_OPTIONS=detect_leaks=0 make test
make tsan && make confine-tsan
```
Cloud: see cloud/api README (pytest). Web: npm run build.

## Test steps
- `make test` (750 checks on Linux, ASan+UBSan; 760 with the macOS script)
- `make stress` (300 connections, ASan+TSan)
- `make confine-tsan` (48 checks)
- `python3 tests/test_macos_confine.py ./agentweir` (macOS seatbelt, 10 checks)
- `python3 examples/redteam/run.py ./agentweir` (6 scenarios)
- cloud pytest (42 tests)

## Questions we want answered
1. Can the policy engine be bypassed via Host header, DNS rebinding, or IPv6?
2. Is the audit chain tamper-evident under an attacker with write access?
3. Does `--confine` actually prevent network bypass (raw sockets, DNS libraries)?
4. Are secrets reliably redacted, or do unusual shapes leak?
5. Are there privilege escalation or confused-deputy paths in MCP proxy?
6. Is the cloud API safe against cross-org access and injection?

## Known limits
See docs/KNOWN_LIMITS.md and docs/threat-model.md.
No document claims the product is secure.
