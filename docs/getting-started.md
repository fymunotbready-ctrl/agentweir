# Getting started

## 10-minute path

Time on a clean container: ~8 minutes (measured on gVisor Linux VM).

1. Install and demo in one command (~30s):
   `curl -fsSL https://raw.githubusercontent.com/fymunotbready-ctrl/agentweir/main/install.sh | sh -s -- --demo`
   Without `--demo` the script only installs; run the rest of these steps yourself. If `$PREFIX/bin` is not on your `PATH`, the installer prints the `export PATH=...` line to add.
2. `agentweir selftest` — expect 4 PASS (~2s).
3. `agentweir init` — creates `policy.conf` with comments (~1s).
4. `agentweir demo` — runs a bundled harmless demo agent: reads a file, creates one, deletes one, calls an unknown host (blocked), and reports a tool call containing a fake token (redacted). It then checks its own log for those records and prints `DEMO OK` with an audit summary and chain verification (~5s). `MISSING` plus a non-zero exit means the demo did not see what it claims; please report it.
5. `agentweir audit demo's log` — readable event list + "chain valid" or break location. (The demo prints the log path.)
6. `agentweir run --policy policy.conf --log audit.jsonl -- <your command>` — run your own agent.
7. `agentweir verify audit.jsonl` — confirms the chain.

## 5-minute tour (shorter)

1. Install (above).
2. `agentweir selftest`.
3. `agentweir demo` — the whole first-run path, with self-checks.
4. See a block with your own command: `agentweir run --policy policy.example.conf --log demo.jsonl -- curl -sS http://example.com`
5. Watch then draft: monitor mode + `report` + `suggest`.
6. Verify integrity: `agentweir verify demo.jsonl`.

## Onboarding checklist for a new team

- [ ] Pick an install path (system vs `PREFIX=$HOME/.local`).
- [ ] Decide enforce vs monitor for the first week (start in monitor).
- [ ] Review every line of `agentweir suggest` output before enforcing.
- [ ] Set up `--confine` on Linux CI runners for untrusted agents.
- [ ] Upload logs to the cloud dashboard (optional): `agentweir push`.
- [ ] Set `AGENTWEIR_TOKEN` for cloud pushes.

## Distribution status

- Homebrew tap: not published yet (see RELEASING.md step 5).
- Docker: image builds from source; `examples/docker-compose.yml` for strong enforcement.
- GitHub Action: `actions/agent-scan@v0.3.0` for config scanning.

## CI

The workflow `.github/workflows/ci.yml` runs `make`, `make test`, `make stress`, `make confine-tsan` on Linux, and `tests/test_demo.py`, which walks this first-run path end to end (selftest, init, demo, its self-checks, audit, verify) and fails if the demo's log is missing any record it claims.

`tests/test_install.sh` covers the installer without a published release or the network: it builds the release tarball and `SHA256SUMS` the way the release workflow does, serves them locally, and runs `install.sh` against that server for twelve cases (latest tag with `--demo`, a tampered checksum, a pinned `AGENTWEIR_VERSION`, the `curl | sh` pipe form, an unsupported OS/CPU, a `SHA256SUMS` without this asset, an archive with no binary, a binary whose version works but whose demo fails, a bare `AGENTWEIR_VERSION`, the `cp` fallback when `install(1)` is missing, a missing release asset, and a non-archive asset). It is part of `make test` and of the CI `getting-started` job.
