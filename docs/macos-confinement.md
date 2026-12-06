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

### Localhost-only limitation

The profile allows outbound to **any** localhost/127.0.0.1 port, not just the
proxy. A program that connects to another service listening on localhost
(e.g. a database, SSH agent, other dev server) can still reach it. The profile
is therefore a best-effort speed bump, not a network boundary.

### Cleanup

The temporary seatbelt profile is written to `/tmp/agentweir-sb-XXXXXX` and
removed when the command exits (including on failure). If agentweir is killed
abruptly, stale files may remain; they contain only the profile text, no
secrets.

## What it does not do

- No filesystem or process sandbox.
- No protection against a program that talks to another localhost service.
- No independent security review. See `SECURITY.md` and `docs/threat-model.md`.

## Decision: keep experimental support, recommend Docker for real isolation

- **Keep** the sandbox-exec path: it compiles, degrades gracefully (clear error
  if `sandbox-exec` is missing), and is better than nothing for quick local runs.
- **Recommend Docker** (`examples/docker-compose.yml`) for any real isolation
  requirement on macOS: it provides an actual network boundary, is testable, and
  does not depend on a deprecated Apple tool.
- Do not claim the macOS path is secure or equivalent to Linux confinement.
  Label it experimental/unverified in all docs and release notes.
## What was actually tested here

- Build: compiles with `__APPLE__` defined (CI runs `make` on macOS).
- Runtime: NOT tested on real macOS hardware in this environment. The `sandbox-exec` path is experimental and deprecated by Apple. Docker is recommended for real isolation.
- No claim of macOS confinement equivalence to Linux.
