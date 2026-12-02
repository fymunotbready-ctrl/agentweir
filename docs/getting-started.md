# Getting started

## 5-minute tour

1. Install: `curl -fsSL https://raw.githubusercontent.com/fymunotbready-ctrl/agentweir/main/install.sh | sh`
2. `agentweir selftest` (expect 4 PASS).
3. See a block: `agentweir run --policy policy.example.conf --log demo.jsonl -- curl -sS http://example.com`
4. Watch then draft: monitor mode + `report` + `suggest`.
5. Verify integrity: `agentweir verify demo.jsonl`.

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