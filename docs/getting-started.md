# Getting started

## 10-minute path

Time on a clean container: ~8 minutes (measured on gVisor Linux VM).

1. Install: `curl -fsSL https://raw.githubusercontent.com/fymunotbready-ctrl/agentweir/main/install.sh | sh` (~30s)
2. `agentweir selftest` — expect 4 PASS (~2s).
3. `agentweir init` — creates `policy.conf` with comments (~1s).
4. `agentweir demo` — runs a bundled harmless demo agent: reads a file, writes a file, deletes a file, calls an unknown host (blocked), emits a fake secret (redacted). Prints an audit summary and chain verification (~5s).
5. `agentweir audit demo's log` — readable event list + "chain valid" or break location. (The demo prints the log path.)
6. `agentweir run --policy policy.conf --log audit.jsonl -- <your command>` — run your own agent.
7. `agentweir verify audit.jsonl` — confirms the chain.

## 5-minute tour (shorter)

1. Install (above).
2. `agentweir selftest`.
3. See a block: `agentweir run --policy policy.example.conf --log demo.jsonl -- curl -sS http://example.com`
4. Watch then draft: monitor mode + `report` + `suggest`.
5. Verify integrity: `agentweir verify demo.jsonl`.

## Onboarding checklist for a new team

- [ ] Pick an install path (system vs `PREFIX=$HOME/.local`).
- [ ] Decide enforce vs monitor for the first week (start in monitor).
- [ ] Review every line of `agentweir suggest` output before enforcing.
- [ ] Set up `--confine` on Linux or macOS CI runners for untrusted agents.
- [ ] Upload logs to the cloud dashboard (optional): `agentweir push`.
- [ ] Set `AGENTWEIR_TOKEN` for cloud pushes.

## Distribution status

- Homebrew tap: not published yet (see RELEASING.md step 5).
- Docker: image builds from source; `examples/docker-compose.yml` for strong enforcement.
- GitHub Action: `actions/agent-scan@v0.3.0` for config scanning, and `actions/agent-gate@v0.3.0` to fail a job whose audit log contradicts the approved policy. `main` also carries the next release's features; pin a tag for a repeatable install.

## CI

The workflow `.github/workflows/ci.yml` runs `make`, `make test`, `make stress`, `make confine-tsan` and `make fuzz` on Linux. Two macOS jobs run the seatbelt check and the full suite. Separate jobs cover getting-started, compose smoke, the scanner and the gate.
