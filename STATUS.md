# STATUS

Last updated: 2026-12-04

## Current milestone
M6 — integration guides. BLOCKED: waiting for the target framework list from the
user / design partners. Not guessed.

## Done
- C++ core: policy engine, proxy, confinement (Linux), audit log, redaction,
  capture, MCP proxy, questionnaire autopilot.
- M1: `agentweir init`, `demo`, `audit`; 10-minute getting-started; CI smoke job.
- M2: six policy templates, `init --template`, `policy check`, `policy explain`.
- M3: cloud approval inbox (API, web page); core terminal approval via
  `approval_tool`; timeout defaults to deny.
- M4: dashboard timeline with search/agent/outcome/date filters, authenticated
  JSON/CSV export, public read-only demo mode with seeded data.
- M5: GitHub OAuth with state + PKCE; org roles enforced on org, policy, alert,
  approval and billing endpoints; role tests.
- M9: threat model, review brief, fuzz tests (policy parser, redaction, audit
  chain tamper/truncation, proxy malformed input) wired into `make fuzz` and CI.
- Stages 0-4, 6, 7 of the launch roadmap: positioning, discovery docs, release
  workflow, Dockerfile, Homebrew formula script, DEPLOY/DATA docs, Stripe
  checkout + signed webhook, health check with DB probe, launch/verified/triage
  docs, paid-tier doc.

## Tests
- `make test`: C++ suites under ASan.
- `make fuzz`: 220 policy-parser cases; redaction, audit-chain and proxy fuzz.
- Cloud: 39 pytest tests (api, approvals, billing, reports, roles, hash chain,
  checkpoint upload verification and its persistence, schema upgrade including
  concurrent startup).
- `make stress`: 300 concurrent proxy connections under ASan/TSan.
- Web: `npm run build`.

## Blocked / HUMAN
- Target framework list for M6 (HUMAN — waiting).
- GitHub OAuth app creation; Homebrew tap + token; Stripe/domain/hosting
  accounts; independent security review; trademark/domain; production deploy
  approval.

## Known gaps
- Dashboard checked in a browser against live seeded sessions (filters,
  selection, JSON/CSV export); the cloud preview edge blocks `/api/*`, so the
  panel falls back to read-only demo mode there.
- Log uploads re-verify the SHA-256 chain server-side, and an uploaded
  `LOG.checkpoint` is checked against the chain, so a log re-hashed after the
  checkpoint was written is flagged. Both verdicts are stored on the session
  and shown beside the chain badge on the session page. A checkpoint that is
  itself rewritten, or one whose HMAC is forged, cannot be checked without the
  writer's key; that stays offline (`agentweir verify LOG --key FILE`).
- Schema changes go through `create_all` plus an additive column sync at startup
  (`ensure_schema`): existing databases gain new nullable columns (or ones with
  a server default). Workers starting together retry losing "already exists"
  and lock errors instead of crashing; anything else raises. Dropping, renaming,
  retyping, backfilling or indexing an existing table still needs a manual
  migration. There is no Alembic tree, though `alembic` is listed as a
  dependency and `docs/DEPLOY.md` mentions running migrations. The concurrency
  guard is tested on SQLite only; no Postgres server was available here.
- Docker image not runtime-tested here (no Docker available).
- macOS confinement (`run --confine` with a seatbelt profile through
  `/usr/bin/sandbox-exec`) is written and its profile text is tested on Linux,
  and CI on `macos-latest` (arm64) runs it for real: a direct socket to 1.1.1.1
  is denied, a proxied request works, and the log records `net.confine` as
  enforced. Intel (`macos-15-intel`) is blocked by the account's Actions
  billing, and other macOS versions are untested. It fails
  closed, logs `net.confine` with `confidence: enforced`, and confines network
  only. `docs/macos-confinement.md` lists the checks to run on a Mac.
- Billing/SSO/SCIM are scaffolding only; no provider is wired.
- No independent security review; docs make no certification claims.

## Next
Complete M6 once the framework list arrives. Everything else is awaiting HUMAN
items above.
