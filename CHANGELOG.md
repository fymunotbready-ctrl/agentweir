# Changelog

## Unreleased
- `install.sh`: one-command install of a release binary that verifies the published SHA-256 checksum and refuses to install on a mismatch.
- Release builds now cover Linux x86_64, Linux arm64 and macOS arm64, and fail if the binary's reported version does not match the tag.
- `agentweir version` is set from the build (`make VERSION=...`); it no longer reports a stale hardcoded 0.2.0 (the v0.2.1 and v0.2.2 releases both shipped a binary claiming 0.2.0).
- `make tsan` and `make stress` targets, so the documented stress test is reproducible; CI runs it.
- Homebrew formula renders from a template per tag (`scripts/render-homebrew-formula.sh`) instead of carrying a dead URL.
- README: real repository URLs, correct install paths, corrected test count.

## 0.2.0
- `report` and `suggest` commands: summarize a log and draft an allowlist from observed traffic.
- Blocked connections now print a visible notice; close records keep the true decision.
- `version` command, `make STATIC=1`, Dockerfile, Docker Compose enforcement example.
- GitHub Action for the config scanner, CI on Linux and macOS, release workflow with checksums.

## 0.1.0
- First prototype: allowlist proxy, private-address blocking, hash-chained audit log, `run`/`proxy`/`check`/`verify`.
