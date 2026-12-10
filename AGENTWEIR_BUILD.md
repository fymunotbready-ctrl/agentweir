# AGENTWEIR: BUILD HARNESS

Put this file in the repo root. Kickoff prompt for the agent:

> Read AGENTWEIR_BUILD.md completely. Follow the LOOP in it exactly. Do not stop, do not ask me questions, do not summarize and wait. Keep going until every task is checked or blocked. Resume from TASKS.md if context resets.

---

## 1. MISSION

Turn AgentWeir from a developer CLI into something a security or platform team can try in 10 minutes and use as **audit evidence for AI coding agents**: what the agent connected to, what was blocked, what a human approved, with a log nobody can quietly edit.

Positioning sentence (use everywhere): **"Audit evidence and default-deny control for AI coding agents."**

## 2. DEFINITION OF DONE (each item must be proven by command output)

- [x] `make test` passes with ASan/UBSan, and the test count is higher than the current 247 (760: 750 on Linux, 10 on macOS)
- [x] Cloud API tests pass (42) and the web build passes
- [x] `docker compose up` starts the cloud dashboard + API with one command, no GitHub OAuth required (CI `smoke-compose` job, green)
- [x] A user can run one command to wrap a real coding agent, and see the session in the dashboard within 2 minutes (`wrap`; auto-push is opt-in)
- [x] `agentweir evidence` produces an HTML (and PDF-printable) Agent Activity Evidence Report from a log
- [x] `docs/DEMO_SCRIPT.md` exists for a 2-minute recorded demo
- [x] `docs/REVIEW_PACKAGE.md` lets an outside reviewer start without asking questions
- [x] `FINAL_REPORT.md` lists what works, what was tested, what was NOT tested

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

## 6. TASKS

The task list and its current state live in `TASKS.md`. Every item in Phases 1-9
is checked there, each with the test or CI run that proves it. This section is
kept only as the original specification; do not add a second checklist here.

## 7. HUMAN-ONLY ITEMS (never attempt; write steps into `NEEDS_HUMAN.md`)

GitHub OAuth app, Homebrew tap + token, hosting account + domain, independent security review, live LLM API key, Stripe keys, any real customer or pilot.

## 8. ONE TRUTH ABOUT "DONE"

"Done" here means built and verified by tests on Linux. It does NOT mean audited or proven secure. Only an independent reviewer can change that. Keep the language in the product honest; that honesty is the selling point for a security buyer.
