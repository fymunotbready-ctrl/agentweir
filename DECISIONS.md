# DECISIONS

Reversible technical decisions made during autonomous work, newest first.

## 2026-12-05 — Test the real install path on every build, offline
- `tests/test_install.sh` builds the release tarball and `SHA256SUMS` the way `release.yml` does, serves them from a local HTTP server and puts a `curl` shim earlier on `PATH` that rewrites the installer's GitHub release URLs (including the `/releases/latest` redirect resolution) to that server. `install.sh` is not modified or intercepted in any other way, so its download, checksum, extract and install code runs as written.
- Scenarios: latest tag with `--demo` into a temp `PREFIX` not on `PATH`, a tampered `SHA256SUMS` (must exit non-zero and install nothing), a pinned `AGENTWEIR_VERSION` (must skip the latest lookup), the documented `sh -s -- --demo` pipe form, an unsupported OS and CPU (refused before any download, with `uname` shimmed), a `SHA256SUMS` that has no entry for this asset, an archive that checksums but lacks the binary, and a binary whose version works but whose demo fails, a bare `AGENTWEIR_VERSION`, the `cp` fallback when `install(1)` is missing, a missing release asset, and a non-archive asset. 38 checks; it is part of `make test` and of the CI `getting-started` job.
- A review pass trimmed it to 17: the installed binary is compared byte-for-byte with the built one instead of also asserting it exists and reports a version, the pipe form no longer repeats the `PATH` hint check, `SHA256SUMS` is built once and restored from a saved copy, the server log is truncated before scenario A so the 404 count is not cumulative, the tar listing is sorted so packaging order is not asserted, and the shim calls the curl found on `PATH` instead of hardcoding `/usr/bin/curl`.
- The tag, asset name and expected version come from the binary under test (`agentweir version`) and from `uname`, so a release build with `VERSION=` set, or another arch, is covered without editing the test. Platforms `install.sh` refuses (macOS x86_64, unknown OS/arch) skip with a message instead of failing.
- Still not covered: a real GitHub download (TLS, DNS, redirects), and the `sudo` fallback and default `/usr/local` prefix. The `sudo` branch is the one place a shim cannot honestly stand in for the real thing — a fake `sudo` would test the fake — so it stays a manual check. The demo-failure message after a successful install is now exercised by scenario H, which packages a stub binary whose `version` exits 0 with the release's version but whose `demo` exits non-zero; that tests the stub rather than a real build, so it is a narrower check than the rest and is documented as such.

## 2026-12-04 — Make the first-run demo prove what it claims
- File capture diffs a before/after snapshot of `--watch DIR`, so a file created *and* deleted during the run leaves no net change and is invisible. The demo now deletes a file that exists before the run and keeps the created one, instead of creating and deleting the same file.
- The audit log and policy live outside the watched directory, so capture reports the demo's own files rather than `audit.jsonl` and its lock.
- The self-reported `emit` event is written after `run` exits: emitting while `run` is still active meant the record was silently dropped (it was piped through `>/dev/null`), so redaction and `best_effort` were never shown.
- `agentweir demo` now checks its own log for readability and chain validity, the blocked connection, the created and deleted files, the `emit` record and the redacted token, prints `DEMO OK` or `MISSING ...`, and exits non-zero on failure. It previously exited 0 unconditionally, and CI hid it behind `|| true`.
- `agentweir audit` printed `file.write `, `exec ` and `exit ` with nothing after them, because those records keep their detail in a `data` object. It now prints the file's path and change, the exit code, and the reason; the demo's summary is where a new user reads those records.
- `tests/test_demo.py` also exercises `install.sh --help` and its unknown-flag rejection. The installer's full path is covered separately by `tests/test_install.sh` (added 2026-12-05), which serves a locally built release asset.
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