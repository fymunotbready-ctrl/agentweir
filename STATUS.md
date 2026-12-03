# STATUS

## Current milestone
M1 — The 10-minute first experience (init, demo, audit, getting-started, CI smoke job, recording script done; Docker not testable in this env)

## Done
- C++ core: policy engine, proxy, confinement (Linux), audit log, redaction, capture, MCP proxy, questionnaire autopilot.
- M1: `agentweir init`, `agentweir demo`, `agentweir audit` commands; getting-started 10-min path; CI getting-started smoke job.
- M2: policy templates (6), `init --template`, `policy check`, `policy explain`; tests.
- M3: cloud approval inbox + API + tests; web approvals page; core terminal approval via `approval_tool` policy key; e2e timeout-default-deny test passes.
- M4: dashboard timeline + filters (search, agent, outcome, date), export JSON/CSV, public read-only demo mode with seeded data.
- M5: GitHub OAuth state+PKCE; roles enforced on org policies, alerts, approvals, member role changes; role tests.
- M6: BLOCKED — waiting for target framework list from design partners (per instructions). Still blocked.
- M7 (partial): KNOWN_LIMITS, CONTRIBUTING, CODE_OF_CONDUCT, issue templates, DEPLOY, DATA, DEPENDENCY_REPORT pending, release dry run not done.
- M8 (partial): DEPLOY.md, DATA.md drafted; Stripe/health/logs/backups not implemented.
- M9: REVIEW_BRIEF.md, threat model finalized; fuzz tests for policy parser, redaction, audit-chain tamper, proxy malformed input.
- Cloud API: auth/orgs/sessions/policies/alerts/billing, plan gating, org summary.
- Cloud web: dashboard, policies editor, orgs dashboard.
- Tests: 76 (asan) + 48 (tsan) + 10 (cloud) + red-team 6/6 + bench 300/300.
- Docs: README, SECURITY.md, threat-model (draft), getting-started, macos-confinement, billing-sso-scim.
- Install: install.sh, Dockerfile, Homebrew formula (unpublished), GitHub Action scanner.
- AgentTrace module present (separate product, not integrated).
- ARCHITECTURE_NOTES.md written.

## Blocked / HUMAN
- GitHub OAuth app creation (HUMAN).
- Homebrew tap repo + token (HUMAN).
- Independent security review (HUMAN).
- Real billing provider wiring (HUMAN).
- Target framework list for M6 (HUMAN — waiting).

## Partly done milestones
- M1: install path + Docker + run exist; init/demo/audit missing.
- M7: formula + workflow + SECURITY.md + install.sh exist; dry run not done, dep report/known limits/review brief missing.
- M9: threat model draft exists; fuzz/review brief missing.
- M2/M3/M4/M5/M8: not started.

## Next
Begin M1: implement `agentweir init`, `agentweir demo`, `agentweir audit`; update getting-started.md; add CI job for getting-started path.
