# Threat model (draft, pre-review)

This document is a working threat model for agentweir. It is **not** an
independent security review and makes no compliance claims.

## Assets

- The audit log (JSONL) and its hash chain.
- The allowlist policy (what hosts a wrapped program may reach).
- The cloud-stored sessions/events and org membership.
- The proxy listener and its control socket (confined mode).

## Trust boundaries

1. Host OS / root. agentweir assumes a non-malicious host. A root attacker
   defeats everything.
2. The wrapped command. Treated as untrusted for *network reachability* only.
   It may attempt to bypass proxy env vars; `--confine` (Linux) blocks that
   at the kernel. It is not confined for files/processes.
3. Policy author. Trusted to write a correct allowlist. agentweir does not
   validate that an allowlist is "safe", only that it is syntactically valid.
4. Cloud API. Trusted component; protects data via auth + org membership.

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| Program ignores proxy env vars | `--confine` network namespace (Linux) | Not available on macOS/Windows |
| DNS exfiltration via allowed host | None (host-level allowlist) | Subdomain/alias abuse possible |
| Log tampering | Hash chain linkage | Determined attacker with file write |
| Shell injection in push/pull | execvp argv, no shell | None known |
| Org data leakage | require_org_member on all org endpoints | Bugs in new endpoints |
| Upload DoS (huge file) | 25 MiB cap + 100k event cap | Memory during parse |
| Confined grandchild pipe stall | non-blocking drain + FD_CLOEXEC | Late grandchild output not captured |

## Out of scope

Filesystem sandboxing, process isolation, HTTPS inspection, root attacker,
side channels, supply-chain of the compiler/toolchain.
## Known bypasses and limits (draft)

| Limit | Impact | Mitigation |
|---|---|---|
| Proxy env-var bypass (plain `run`) | Network bypass | Use `--confine` on Linux |
| HTTPS not inspected | Host only, no URL/body | Documented; no claim of content filtering |
| Unix sockets shared under `--confine` | Local service access | Documented |
| Audit chain rebuild by full-write attacker | Undetectable without checkpoint | Hold signed checkpoint offline |
| `deny_tool`/`approval_tool` name filtering | Renamed capability bypass | Documented |
| Redaction pattern gaps | Secret leakage | Pattern matching only; no guarantee |
| macOS confinement experimental | Weak isolation | Docker recommended |
| No independent review | Unverified claims | HUMAN: hire reviewer |
