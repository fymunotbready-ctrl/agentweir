# Whole-branch code review (pre-merge)

Scope: branch `freebuff/8ed94890a80dfa69e29fbd04` vs `freebuff-base`.

## Fixed during review
- `src/main.cpp` `cmd_wrap`/`cmd_push`: shell arguments (binary, policy, log, command args, token) are now quoted via `shell_quote`, closing a command-injection vector when paths or tokens contain shell metacharacters.
- `cloud/api/app/auth.py` `verify_password`: cap PBKDF2 iterations (1..10,000,000) so a crafted stored hash cannot force an expensive verification (DoS).

## Findings not fixed (low risk / out of scope)
1. `orgs.set_member_role` does not prevent removing the last owner; consider guarding.
2. `org_summary` does N+1 queries over sessions/events; fine at current scale, revisit if orgs grow.
3. `ensure_schema` is additive only: indexes/constraints declared on an existing table are not added; documented in `docs/`.
4. `make stress` under ASan was flaky (289-300/300) because the connection cap was 256 while the test opens 300. Raising it to 1024 fixed this; ASan then passed 300/300 across repeated runs.
5. Cloud API exercised only on SQLite here; Postgres path (race markers) not runtime-tested.
6. `wrap` still uses `system()`; quoting is now applied, but a future refactor to `execvp` would remove the shell entirely.
7. Secret redaction is pattern-based; coverage gaps are listed in `docs/KNOWN_LIMITS.md`.

## Verified clean
- Cloud API pytest: 41 passed.
- Web build: passes.
- C++ `make test`/`make asan`/`make tsan`/`make confine-tsan`/`make fuzz`: pass.
- Auth: JWT + API keys; org membership enforced via `require_org_member`/`require_org_role` on every private route inspected.
- SQL: ORM/parameterized; no raw string interpolation in queries.
- HTML output in `cmd_evidence`: user fields escaped via `html_escape`.
- Web: React escapes rendered values; no `dangerouslySetInnerHTML` found.

## Recommendation
Merge after the blocked items (Docker compose-up, independent security review) are resolved; none of the remaining findings are merge-blocking.
EOF
echo ok