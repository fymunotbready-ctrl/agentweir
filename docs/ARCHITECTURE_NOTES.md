# AgentWeir — Architecture Notes (verified against code)

## 1. What exists

### C++ core (`src/`)
- `main.cpp` — single-file CLI and proxy. Commands: version, selftest, verify, checkpoint, redact, report, questionnaire, hall, push, pull, suggest, check, emit, mcp-proxy, proxy, run, (plus `__sandbox-init` internal).
- `policy.hpp` — policy parser (allow/deny by host/port, per-verb HTTP, deny_tool for MCP).
- `net.hpp`, `confine.hpp`, `mcp.hpp`, `audit.hpp`, `redact.hpp`, `fs.hpp`, `emit.hpp`, `json.hpp`, `sha256.hpp`, `util.hpp` — supporting headers.
- Kernel confinement (`--confine`): Linux user+network namespaces with loopback relay (`confine.hpp`). macOS path uses sandbox-exec (experimental).
- `cmd_questionnaire` — questionnaire autopilot.

### Cloud API (`cloud/api/`)
- FastAPI app: `app/main.py`, `app/models.py`, `app/database.py`, `app/auth.py`.
- Routers: `sessions.py` (upload, caps, alerts trigger), `orgs.py` (CRUD, summary), `policies.py`, `alerts.py`, `billing.py` (status + plan limits), `auth.py`.
- SQLite/Postgres via SQLAlchemy; Alembic migrations.

### Cloud Web (`cloud/web/`)
- Next.js: dashboard, policies editor, orgs dashboard. 8 routes.

### AgentTrace (`agenttrace/`)
- Python module: audit chain verification + evals + regression + CI output. Separate product candidate.

### SDKs (`sdk/python`, `sdk/node`)
- Thin wrappers around `emit`.

### Tooling
- `tools/agent_scan.py` — read-only scanner for agent/MCP configs.
- `examples/redteam/run.py` — 6 adversarial scenarios.
- `tests/` — test_agentweir.py (76), test_log.py, test_phase2.py, test_phase3.py (48), test_demo.py, test_install.sh (offline installer end to end), stress.py, bench.py.
- `packaging/homebrew/`, `scripts/render-homebrew-formula.sh`, `Dockerfile`, `install.sh`.
- `.github/workflows/ci.yml`, `release.yml`.

### Docs
- README.md, SECURITY.md, docs/threat-model.md (draft), docs/getting-started.md, docs/billing-sso-scim.md, docs/macos-confinement.md, docs/capture.md, docs/log-threat-model.md.

## 2. How to build and run

- Build: `make` (release), `make asan`, `make tsan`.
- Tests: `make test` (runs asan + all python suites), `make stress`, `make confine-tsan`.
- Self-test: `./agentweir selftest`.
- Cloud API: `cd cloud/api && pip install -r requirements.txt && DATABASE_URL=... SECRET_KEY=... uvicorn app.main:app`.
- Cloud web: `cd cloud/web && npm install && npm run build && npm run dev`.
- Red-team: `python3 examples/redteam/run.py ./agentweir`.
- Bench: `python3 tests/bench.py`.

## 3. Verified vs. unverified

Verified: C++ 76+48 tests (ASan/TSan), cloud 10 pytest, web 8 routes, red-team 6/6, bench 300/300, macOS compile under __APPLE__.
Unverified: real macOS runtime, independent security review, deployment, customer discovery, AgentTrace integration.

## 4. What does NOT exist yet (vs. build instructions)

- `agentweir init`, `agentweir demo`, `agentweir audit` commands.
- `policies/` template folder, `agentweir policy check/explain`.
- Web approval inbox, Slack notifications.
- Dashboard timeline/filters/export/demo mode.
- GitHub OAuth login, org roles enforcement (cloud has orgs but no OAuth login flow).
- Framework integrations (waiting for target list).
- Release workflow dry run, dependency report, known limits page, review brief.
- Cloud deploy, Stripe, retention/deletion docs.
- Threat model finalization, fuzz tests.

## 5. Conventions

- Single-file C++ (main.cpp + headers). No external C++ deps.
- Cloud API uses FastAPI + SQLAlchemy. Web uses Next.js.
- Tests are Python scripts invoking the binary.
- Commit identity: fymunotbready-ctrl / fymunotbready@gmail.com. No telemetry. No security/compliance claims.
