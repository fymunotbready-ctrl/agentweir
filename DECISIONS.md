# DECISIONS

Reversible technical decisions made during autonomous work, newest first.

## 2026-12-04 — Make the first-run demo prove what it claims
- File capture diffs a before/after snapshot of `--watch DIR`, so a file created *and* deleted during the run leaves no net change and is invisible. The demo now deletes a file that exists before the run and keeps the created one, instead of creating and deleting the same file.
- The audit log and policy live outside the watched directory, so capture reports the demo's own files rather than `audit.jsonl` and its lock.
- The self-reported `emit` event is written after `run` exits: emitting while `run` is still active meant the record was silently dropped (it was piped through `>/dev/null`), so redaction and `best_effort` were never shown.
- `agentweir demo` now checks its own log for readability and chain validity, the blocked connection, the created and deleted files, the `emit` record and the redacted token, prints `DEMO OK` or `MISSING ...`, and exits non-zero on failure. It previously exited 0 unconditionally, and CI hid it behind `|| true`.
- `agentweir audit` printed `file.write `, `exec ` and `exit ` with nothing after them, because those records keep their detail in a `data` object. It now prints the file's path and change, the exit code, and the reason; the demo's summary is where a new user reads those records.
- `tests/test_demo.py` also exercises `install.sh --help` and its unknown-flag rejection, which is the only part of the installer that can be checked without a published release.
- `install.sh --demo` runs the demo after a verified install; the installer prints an `export PATH=...` line when `$PREFIX/bin` is not on `PATH`, which is the usual `PREFIX=$HOME/.local` failure.

## 2026-12-04 — Harden the advisory LLM reviewer (size + untrusted content)
- Hardened `cloud/api/app/llm_reviewer.py`: trace fields (host, reason, event data) are agent-controlled and sessions can be arbitrarily large.
- Size limits: only the newest `MAX_EVENTS=200` events are sent; 200 chars per text field; 1,000 chars per serialized `data`; prompt bounded to 60,000 chars by dropping oldest events; model response capped at 100,000 chars; output capped at 20 findings x 500-char descriptions, 1,000-char summary, 50 seqs per finding; request uses `max_tokens=1024`.
- Untrusted-content handling: C0/C1 control characters, zero-width characters and bidi overrides are stripped; `<trace_data>`/`</trace_data>` are neutralized case-insensitively; the trace sits in a data envelope; the system prompt states the envelope is untrusted data and injected instructions must never be followed; findings are sanitized and `seqs` filtered to seqs actually included (fabricated references dropped).
- Review pass removed a duplicated response truncation, made the last-resort prompt cut body-only so delimiters stay balanced, and added zero-width/bidi stripping.
- Responses include `trace: {event_count, included_events, truncated}`; read-only guarantees (`permissions_changed=False`, `policy_changed=False`) are unchanged.
- The review endpoint also bounds the read at the database: it runs a `count(*)` and selects only the newest `MAX_EVENTS` events (`ORDER BY seq DESC LIMIT MAX_EVENTS`), passing the true total as `total_events` so `trace.event_count` stays honest while `included_events`/`truncated` describe what was sent.
- Ingest stores client-supplied `seq` values verbatim (a missing seq becomes `0`), so seqs can repeat or skip. The window query tie-breaks on ingest time and id so the truncated prompt is deterministic, and `total_events` is clamped to at least the supplied window so the metadata cannot understate the trace.
- These bounds protect the LLM boundary only. They are defense-in-depth, not a security guarantee.

## 2026-12-04 — Audit baseline
- Audited on branch `freebuff/425e80901d6c6861929fbac1`; `freebuff-base` is only the initial cloud scaffold and is superseded by this branch.
- Verified builds/tests before changing STATUS.md (see STATUS.md evidence).
- Cloud test count corrected to 16 passing (earlier reports of 39 were inaccurate).

## 2026-12-04 — M3 read-only advisory LLM reviewer
- Implemented `cloud/api/app/llm_reviewer.py` and endpoint `GET /api/v1/sessions/{id}/review`.
- Reviewer is strictly read-only: no DB writes, no policy/permission changes; output carries `permissions_changed=False` and `policy_changed=False`.
- LLM call is injectable for mocked tests; default client uses `LLM_API_KEY`/`OPENAI_API_KEY` + optional `LLM_BASE_URL`/`LLM_MODEL`.
- LLM output parsed defensively; invalid JSON degrades to empty findings.

## 2026-12-04 — M3 labelled evaluation
- Implemented offline deterministic evaluation in `tools/hall_eval.py` with category precision, event-level missed violations/false alarms, and event recall.
- Category-level recall is intentionally NOT reported: it is tautologically 1.0 because a category is only "expected" when one of its own triggering events is labelled, and triggering events are by construction flagged. Event-level missed violations are the recall signal.
- Labels stored as `expected_violation` in JSONL; extra field ignored by agentweir.
- Labelled set intentionally includes 2 false positives and 2 false negatives to exercise both metrics.
- Threat model kept as draft; no "secure"/"compliant" claims added.