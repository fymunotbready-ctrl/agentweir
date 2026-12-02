# macOS confinement

## Status

`agentweir run --confine` is **Linux-only**. macOS has no unprivileged user
or network namespaces, so the confined code path is compiled out on macOS and
`--confine` exits with a clean error:

```
agentweir: error: kernel network confinement is Linux-only
```

This is a documented limitation, not a bug. Do not expect `--confine` to work
on macOS.

## What macOS users can do instead

1. **Env-var proxy mode (default).** `agentweir run --policy ... -- CMD` still
   records and blocks via `HTTP_PROXY`/`HTTPS_PROXY`. A program that ignores
   those variables can bypass it; that is the honest limit.
2. **Docker.** Run the agent inside the provided Docker compose setup
   (`examples/docker-compose.yml`), which puts it on a network with no route to
   the internet except through agentweir. This is the stronger option on
   macOS/Windows.
3. **Experiment with seatbelt (unsupported).** `tools/macos-confinement.sb` is
   a starting `sandbox-exec` profile that denies outbound network except
   localhost. It is provided as a reference only and is not wired into
   agentweir; `sandbox-exec` is deprecated by Apple and the profile has not
   been validated. Use at your own risk.

## Roadmap

Native macOS confinement would require a different mechanism (Network
Extension or a local proxy with packet filter). Not scheduled.