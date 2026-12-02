# macOS confinement (experimental)

## Status

`agentweir run --confine` now **attempts** confinement on macOS using
`sandbox-exec` with a seatbelt profile that denies outbound network except to
localhost. This is **experimental and unverified**:

- `sandbox-exec` is deprecated by Apple and may be removed in future macOS
  releases.
- The profile has not been validated on real macOS hardware in this project's
  CI (CI runs on Linux). Treat it as a speed bump, not a boundary.
- It does **not** provide the kernel network-namespace isolation that Linux
  `--confine` does. A program can still reach localhost services.

## Requirements

- macOS with `sandbox-exec` on `PATH` (ships with macOS).
- If `sandbox-exec` is missing, `--confine` falls back to the normal
  (non-confined) run with a warning.

## What it does

Wraps the command with a seatbelt profile that allows process execution and
file reads, but restricts outbound network to `127.0.0.1`/`localhost` (the
proxy). Everything else is denied by the profile.

## What it does not do

- No filesystem or process sandbox.
- No protection against a program that talks to another localhost service.
- No independent security review. See `SECURITY.md` and `docs/threat-model.md`.

## Stronger option

For real isolation on macOS, use the Docker setup in `examples/docker-compose.yml`,
which puts the agent on a network with no route to the internet except through
agentweir.