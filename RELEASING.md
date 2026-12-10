# Release checklist

1. Add a `CHANGELOG.md` entry. The release version comes from the tag: the
   workflow builds with `VERSION="${GITHUB_REF_NAME#v}"` and fails if
   `agentweir version` disagrees with the tag. The local default in the Makefile
   is the version being prepared (`0.4.0`).
2. `make test` and `make stress` pass locally, and `make` builds cleanly.
   Push and confirm the **ci** workflow is green (Linux and macOS jobs).
3. Tag and push: `git tag -a v0.4.0 -m "v0.4.0" && git push origin v0.4.0`.
   The **release** workflow builds Linux x86_64, Linux arm64, macOS arm64 and
   macOS Intel, writes `SHA256SUMS`, and creates the release.
4. Check the published assets: four tarballs plus `SHA256SUMS`. Then verify
   end to end, which is what a user does:
   ```
   curl -fsSL https://raw.githubusercontent.com/fymunotbready-ctrl/agentweir/main/install.sh | PREFIX="$HOME/.local" sh
   ~/.local/bin/agentweir version     # must print the tag's version
   ```
5. Homebrew. `scripts/render-homebrew-formula.sh v0.4.0` renders the formula for a
   tag (it fills in the tag's source-archive SHA-256). First time only, create the
   tap and publish the formula sh (needs the GitHub CLI signed in as the owner):
   ```
   gh repo create fymunotbready-ctrl/homebrew-agentweir --public \
     --description "Homebrew tap for agentweir"
   git clone https://github.com/fymunotbready-ctrl/homebrew-agentweir /tmp/tap
   mkdir -p /tmp/tap/Formula
   ./scripts/render-homebrew-formula.sh v0.4.0 > /tmp/tap/Formula/agentweir.rb
   git -C /tmp/tap add -A && git -C /tmp/tap commit -m agentweir && git -C /tmp/tap push
   ```
   Save a classic token with the `repo` scope as the repository secret
   `HOMEBREW_TAP_TOKEN` and later tags update the formula automatically.
   On a Mac, confirm `brew tap fymunotbready-ctrl/agentweir && brew install agentweir`.
6. Clean-machine install, timed, on each platform (Linux x86_64, Linux arm64,
   macOS arm64, macOS Intel): target under 5 minutes from a bare machine with `curl` and
   `tar`. Record the actual time in the release checklist.
7. Repository metadata (description and topics) lives outside git:
   ```
   gh repo edit fymunotbready-ctrl/agentweir \
     --description "See every action your AI agents take, block what you did not allow, and prove what happened. Default-deny egress proxy plus a tamper-evident audit log. Early prototype, not a sandbox." \
     --add-topic ai-agents --add-topic agent-security --add-topic llm-security \
     --add-topic egress-proxy --add-topic audit-log --add-topic tamper-evident \
     --add-topic mcp --add-topic ai-safety --add-topic devsecops --add-topic cpp
   ```
8. Post the release notes. Later: build provenance attestations and signed tags
   so security-minded users can verify where binaries came from.
