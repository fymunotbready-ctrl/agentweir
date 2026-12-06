# AGENTWEIR: BUILD HARNESS

Put this file in the repo root. Kickoff prompt for the agent:

> Read AGENTWEIR_BUILD.md completely. Follow the LOOP in it exactly. Do not stop, do not ask me questions, do not summarize and wait. Keep going until every task is checked or blocked. Resume from TASKS.md if context resets.

---

## 1. MISSION

Turn AgentWeir from a developer CLI into something a security or platform team can try in 10 minutes and use as **audit evidence for AI coding agents**: what the agent connected to, what was blocked, what a human approved, with a log nobody can quietly edit.

Positioning sentence (use everywhere): **"Audit evidence and default-deny control for AI coding agents."**

## 2. DEFINITION OF DONE (each item must be proven by command output)

- [ ] `make test` passes with ASan/UBSan, and the test count is higher than the current 247
- [ ] Cloud API tests pass (36+) and the web build passes
- [ ] `docker compose up` starts the cloud dashboard + API with one command, no GitHub OAuth required
- [ ] A user can run one command to wrap a real coding agent, and see the session in the dashboard within 2 minutes
- [ ] `agentweir evidence` produces an HTML (and PDF-printable) Agent Activity Evidence Report from a log
- [ ] `docs/DEMO_SCRIPT.md` exists for a 2-minute recorded demo
- [ ] `docs/REVIEW_PACKAGE.md` lets an outside reviewer start without asking questions
- [ ] `FINAL_REPORT.md` lists what works, what was tested, what was NOT tested

## 3. THE LOOP (repeat until stop condition)

1. Read `TASKS.md` (create it from Section 6 if missing) and `PROGRESS.md`.
2. Take the FIRST unchecked task. Only one at a time.
3. Write the test or acceptance check FIRST. Watch it fail.
4. Implement the smallest change that makes it pass.
5. Run the relevant suite, then `make test` before committing. Paste the real output tail into `PROGRESS.md`.
6. If it fails, fix it. After 5 failed attempts on the same task: write why in `BLOCKED.md`, mark the task BLOCKED, move on.
7. Check the box in `TASKS.md`, append one line to `PROGRESS.md`, `git commit` with a clear message.
8. Go to step 1.

**STOP CONDITION:** every task is checked or BLOCKED, the Definition of Done was verified once more from scratch, and `FINAL_REPORT.md` is written. Not before.

## 4. HARD RULES (breaking these = failure)

- Never mark a task done without running it and pasting the output.
- Never weaken, delete or skip a test to make it pass.
- Never claim "secure", "sandboxed", "compliant", "certified" in code, docs, UI or README. State only what tests verify. No independent review has happened.
- Never let LLM output loosen a rule or grant permission. Deterministic rules are authoritative.
- Never invent users, benchmarks or testimonials.
- No telemetry. The tool makes no network connections of its own.
- Never print or commit secrets. Blocked items go in `NEEDS_HUMAN.md` with exact steps and env var names.
- Do not modify `install.sh` in ways the installer tests don't cover.
- Small commits. The repo must always be in a working state.
- Do not stop to report, ask permission, or celebrate. Next task.

## 5. CONTEXT HYGIENE (free-tier agent)

- Re-read `TASKS.md` and `PROGRESS.md` at the start of every loop; trust files, not memory.
- `src/main.cpp` is large: open only the line ranges you need.
- If you are unsure what to do next: pick the first unchecked task.

## 6. TASKS (in priority order)

### Phase 1: Positioning cleanup
- [ ] 1.1 Rewrite README top section and `docs/POSITIONING.md` around the positioning sentence. Move MCP, SDK and scanner features below the fold.
- [ ] 1.2 Add a "What this does NOT do" box to README (already in docs; surface it)
- [ ] 1.3 Grep for overclaims ("secure", "safe", "protects", "compliant") and fix wording; add a test that fails if banned phrases appear in README/UI

### Phase 2: Dashboard usable without OAuth (OAuth is human-blocked)
- [ ] 2.1 Add email+password or invite-token login to the cloud API (hashed passwords, rate limits), keep GitHub OAuth as optional
- [ ] 2.2 Org creation + API key for `agentweir push`, tested end to end
- [ ] 2.3 Dockerfile for api and web, `docker-compose.yml`, `.env.example`, `docs/DEPLOY.md` (Fly.io/Render/VPS)
- [ ] 2.4 Smoke script: compose up, push demo log, fetch session from API, verify chain linkage

### Phase 3: Wrap a real agent in one command
- [ ] 3.1 Policy presets: `agentweir init --preset claude-code|codex|cursor|generic` with the hosts each tool legitimately needs (package registries, git hosts, model APIs). Mark every host list "starting point, review it".
- [ ] 3.2 `agentweir wrap -- <agent command>`: monitor-mode first run, then `suggest` to propose an allowlist, then enforce
- [ ] 3.3 Auto-push to dashboard after a session when an API key is configured (opt-in, never default)
- [ ] 3.4 Test the whole flow with a scripted fake agent that makes allowed, blocked and private-address requests
- [ ] 3.5 Try the Node built-in fetch bypass case; make `wrap` warn clearly and recommend `--confine` on Linux/Docker

### Phase 4: Evidence report (the thing a buyer actually wants)
- [ ] 4.1 `agentweir evidence <log> --out report.html`: period, agents, hosts contacted, blocked attempts with reasons, human approvals, files changed, chain-verification result, confidence-level breakdown (enforced vs observed vs best_effort)
- [ ] 4.2 Print-friendly CSS so the browser can save it as PDF
- [ ] 4.3 Add a limitations section to every report generated automatically (what the log can and cannot prove)
- [ ] 4.4 Dashboard page that renders the same report per session or per date range
- [ ] 4.5 Tests: golden-file test for the report; tampered log produces a visible FAILED banner

### Phase 5: Approvals and alerts that feel real
- [ ] 5.1 Approval inbox polish: pending count, approve/deny with reason, audit entry for each decision
- [ ] 5.2 Alert rules (blocked metadata-IP attempt, new host first seen, secret pattern redacted) with webhook/email via env config; stub-server tests
- [ ] 5.3 Hall monitor: extend the labelled eval set and report precision/recall honestly in `docs/VERIFIED.md`

### Phase 6: Platform honesty and reach
- [ ] 6.1 macOS: run what can actually be run; document precisely what was and was not tested
- [ ] 6.2 Windows: WSL2 instructions marked untested unless you can test them
- [ ] 6.3 GitHub Action: add a mode that uploads the evidence report as a build artifact

### Phase 7: Review readiness
- [ ] 7.1 Finalize `docs/threat-model.md` (move from draft to review-ready; list assumptions)
- [ ] 7.2 `docs/REVIEW_PACKAGE.md`: architecture, trust boundaries, how to build/run tests, fuzz targets, known limits, scoped questions for a reviewer
- [ ] 7.3 Run `make stress`, `make confine-tsan` and the fuzzers; record outputs

### Phase 8: Demo and final
- [ ] 8.1 `docs/DEMO_SCRIPT.md`: 2-minute script (run agent, show a blocked exfil attempt, show evidence report, show tamper detection)
- [ ] 8.2 Seeded public demo mode refreshed with realistic coding-agent sessions
- [ ] 8.3 Fresh clone, full test run, compose up, run the demo script end to end, record results
- [ ] 8.4 Write `FINAL_REPORT.md`

## 7. HUMAN-ONLY ITEMS (never attempt; write steps into `NEEDS_HUMAN.md`)

GitHub OAuth app, Homebrew tap + token, hosting account + domain, independent security review, live LLM API key, Stripe keys, any real customer or pilot.

## 8. ONE TRUTH ABOUT "DONE"

"Done" here means built and verified by tests on Linux. It does NOT mean audited or proven secure. Only an independent reviewer can change that. Keep the language in the product honest; that honesty is the selling point for a security buyer.
