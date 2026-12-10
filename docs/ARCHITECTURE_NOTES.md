# AgentWeir - architecture notes (checked against the code)

## 1. What exists

### C++ core (`src/`)

- `main.cpp` - single-file CLI and proxy. Commands: `version`, `selftest`,
  `init`, `demo`, `audit`, `verify`, `checkpoint`, `redact`, `report`, `hall`,
  `push`, `pull`, `suggest`, `check`, `emit`, `mcp-proxy`, `proxy`, `run`,
  `wrap`, `questionnaire`, `evidence`/`export`, `retain`, `fleet`, `gate`,
  `timeline`, `policy`, `licence`, `confine-profile`.
- `policy.hpp` - policy parser (allow/deny by host and port, per-verb HTTP,
  `deny_tool` and `approval_tool` for MCP).
- `net.hpp`, `confine.hpp`, `seatbelt.hpp`, `mcp.hpp`, `audit.hpp`,
  `redact.hpp`, `fs.hpp`, `emit.hpp`, `json.hpp`, `sha256.hpp`, `ed25519.hpp`,
  `util.hpp` - supporting headers.
- Kernel confinement (`--confine`): Linux user and network namespaces with a
  loopback relay (`confine.hpp`). On macOS, a deny-by-default seatbelt profile
  through `/usr/bin/sandbox-exec` (`seatbelt.hpp`), checked on arm64 in CI.
- `cmd_questionnaire` - questionnaire autopilot.

### Cloud API (`cloud/api/`)

- FastAPI app: `app/main.py`, `app/models.py`, `app/database.py`, `app/auth.py`.
- Routers: `sessions.py` (upload, caps, alert trigger), `orgs.py` (CRUD,
  summary), `policies.py`, `alerts.py`, `billing.py` (status and plan limits),
  `auth.py`.
- SQLite or Postgres through SQLAlchemy. Schema sync is `create_all` plus an
  additive column pass; there is no Alembic tree.

### Cloud web (`cloud/web/`)

- Next.js: dashboard, policies editor, orgs dashboard, reports page.

### SDKs (`sdk/python`, `sdk/node`)

- Thin wrappers around `emit`.

### Tooling

- `tools/agent_scan.py` - read-only scanner for agent and MCP configs.
- `tools/verify_bundle.py`, `tools/verify_bundle.js` - standalone bundle
  verifiers, embedded into the binary by `scripts/embed_verifier.py`.
- `examples/redteam/run.py` - 6 adversarial scenarios.
- `tests/` - the suites listed in `docs/VERIFIED.md`, plus `stress.py` and
  `bench.py`.
- `packaging/homebrew/`, `scripts/render-homebrew-formula.sh`, `Dockerfile`,
  `install.sh`.
- `.github/workflows/ci.yml`, `release.yml`.

### Docs

- `README.md`, `SECURITY.md`, `docs/getting-started.md`, `docs/KNOWN_LIMITS.md`,
  `docs/threat-model.md` (review-ready), `docs/log-threat-model.md`,
  `docs/capture.md`, `docs/macos-confinement.md`, `docs/COMPLIANCE_MAPPING.md`,
  `docs/REVIEW_PACKAGE.md`.

## 2. How to build and run

- Build: `make` (release), `make asan`, `make tsan`.
- Tests: `make test` (ASan/UBSan plus every Python suite), `make stress`,
  `make confine-tsan`, `make fuzz`. On macOS, `make test` also runs the
  seatbelt check.
- Self-test: `./agentweir selftest`.
- Cloud API: `cd cloud/api && pip install -r requirements.txt`, then set
  `DATABASE_URL` and `SECRET_KEY` and run `uvicorn app.main:app`.
- Cloud web: `cd cloud/web && npm install && npm run build && npm run dev`.
- Red-team: `python3 examples/redteam/run.py ./agentweir`.
- Bench: `python3 tests/bench.py`.

## 3. Verified vs. unverified

Verified: 760 checks (750 on Linux under ASan/UBSan, plus the 10-check macOS
seatbelt script, which passed on arm64 and Intel in CI), cloud 42 pytest, web
build, red-team 6/6, stress 300/300 under TSan. The macOS profile text is
checked on every OS.

Unverified: macOS versions other than the two runners, Docker runtime, Postgres
path, Windows/WSL2, independent security review, customer use.

## 4. What is not built

- Framework integrations for a specific agent list (M6): waiting for the target
  list from design partners. The generic presets and `wrap` exist.
- A wired SSO/OIDC or SCIM provider. `docs/billing-sso-scim.md` is scaffolding.
- A production hosted cloud deployment. The compose file and deploy docs exist,
  but no hosted instance is run by the project.
- Native Windows support.
- An Alembic migration tree, and migrations for dropped or retyped columns.

## 5. Conventions

- Single-file C++ (`main.cpp` plus headers). No external C++ dependencies.
- Cloud API uses FastAPI and SQLAlchemy. Web uses Next.js.
- Tests are Python scripts that invoke the binary.
- Commit identity: fymunotbready-ctrl / fymunotbready@gmail.com. No telemetry.
  No security or compliance claims.
