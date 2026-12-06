# BLOCKED

- 2.4 Smoke script runtime verification: Docker is not installed in this build environment, so `docker compose up` could not be executed. The script `scripts/smoke_compose.sh` is written and passes `bash -n`. Re-run on a host with Docker to verify compose-up + push + fetch + chain linkage.

## 8.3 partial
- Compose-up runtime verification not performed (no Docker in this environment); smoke script `scripts/smoke_compose.sh` syntax-checked only.
- ASan stress run is flaky (289-300/300 across runs) due to ConnectionResetError under ASan overhead; TSan consistently 300/300. Not treated as a code regression; sanitizer reports none.

## Smoke compose verification
- Docker is not installed in this environment, so `scripts/smoke_compose.sh` could not be executed end-to-end here. The script passes `bash -n`. It skips cleanly when docker is absent. Needs a Docker-capable CI runner (the new `smoke-compose` job) or a human to run it.

## Stress test (resolved)
- Root cause of ASan flakiness was `kMaxConnections = 256` while the stress test opens 300 concurrent connections. Raised to 1024. ASan now reports 300/300 across 5+ consecutive runs.
