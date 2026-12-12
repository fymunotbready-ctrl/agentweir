# BLOCKED

## Hall monitor metrics (5.3)

There is no labelled eval set, so precision and recall are not measured. The
rule output itself is tested (a flagged log, a clean log, and the follow daemon).
A meaningful number needs labelled sessions from real agent runs, which do not
exist yet. `docs/VERIFIED.md` says this instead of quoting a made-up figure.

## macOS full suite (informational)

`make test MACOS_CONFINE=0` failed with exit 2 on `macos-15-intel` at commit
`8d12a20` (run 48539080599). The job log returns 403 without admin rights, so
the failing check is not known. The seatbelt step on the same job passed. The
step stays `continue-on-error: true` and is not a pass; do not read a green run
as macOS suite evidence until this is fixed. It passed again at `e6d214f` (run
48541565156) on both macOS runners, so the failure looks intermittent, not
permanent.

## Landlock job: pass confirmed, checks unconfirmed

The `landlock` CI job now drops the Ubuntu 24.04 unprivileged-user-namespace
restriction on the runner and passes (run 48945055374, commit `8ef6ba4`). The job
log needs admin rights to read, so whether the confinement checks ran or skipped
is not confirmed here. The suite prints the reason when it skips; read the log
before quoting a number.

## Environment limits

No open code blocker. These items cannot be checked from this build VM.

- Docker is not installed here, so the image and `docker compose up` were not run
  in this environment. `scripts/smoke_compose.sh` passes `bash -n`, and the CI
  job `smoke-compose` is green on commit `4f3ba57`. A local compose run remains
  unverified here.
- The cloud API is exercised on SQLite only here. The Postgres path is not run.
- macOS versions other than the two CI runners are not tested. Items 2 and 5 to 8
  in `docs/macos-confinement.md` need a Mac and have not been run anywhere.
- A real coding agent with a live model API was not run; no key is available.

Resolved earlier:

- ASan stress flakiness: the connection cap was 256 while the test opens 300.
  Raised to 1024; ASan then passed 300/300.
- Compose smoke heredoc and the always-true `assert` in `scripts/smoke_compose.sh`
  were fixed; CI is green.
- Intel macOS: `macos-15-intel` now starts, passes the seatbelt check and the full
  suite (run 48532435367 on commit `4f3ba57`).
