# Review package (Stage 7)

For an outside reviewer to start without asking questions.

## What agentweir is
Audit evidence and default-deny control for AI coding agents. Runtime security layer: enforces permissions over tool/network calls, human approval gates, tamper-evident audit trail, secret redaction. Ships as C++ CLI/proxy/SDK plus cloud API + web dashboard.

## Trust boundaries
See docs/threat-model.md (review-ready). Summary: host OS/root trusted; wrapped command untrusted for network reachability only; policy author trusted; cloud API trusted with auth+org membership.

## How to build
```
git clone ... && cd agentweir
make            # release binary ./agentweir
make asan       # ASan/UBSan binary ./agentweir-asan
make tsan       # TSan binary ./agentweir-tsan
```
Needs C++17 compiler + make. No network downloads.

## How to run tests
```
make test        # 750 checks on Linux under ASan/UBSan; also runs the 10-check
                 # macOS script on a macOS host, for 760 total
make fuzz        # policy parser + redaction + audit chain + proxy fuzz
make stress      # 300 concurrent connections (ASan + TSan)
make confine-tsan # confined path under TSan
python3 tests/test_macos_confine.py ./agentweir   # macOS only: real seatbelt run
cd cloud/api && DATABASE_URL="sqlite:///./test_smoke.db" SECRET_KEY="test-secret" python3 -m pytest -q   # 42 tests
cd cloud/web && npm install && npm run build
python3 tests/test_wording.py
```

## Fuzz targets
tests/test_fuzz_policy.py, tests/test_fuzz_surface.py (policy parser, redaction, audit chain tamper/truncation, proxy malformed input). Run via `make fuzz`.

## Known limits
docs/KNOWN_LIMITS.md and docs/log-threat-model.md. Key: not a sandbox by default; HTTPS not inspected; not independently reviewed; no compliance certification.

## Scoped questions for a reviewer
1. Is the hash chain construction and verification sound (src/audit.hpp, cloud/api sessions.py)?
2. Does `--confine` actually prevent network bypass on Linux (tests/test_phase3.py)?
3. Are there path traversal / injection issues in policy parsing or emit?
4. Cloud API: cross-org access, SQL injection, auth bypass?
5. Redaction coverage gaps (src/redact.hpp)?
EOF