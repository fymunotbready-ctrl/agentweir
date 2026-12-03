# Launch (Stage 6)

## Launch post (draft)
AgentWeir is an open-source policy gate for AI agent tool calls. It sits between your agent and its tools, applies an allow/deny policy, asks a human for risky calls, and writes a tamper-evident audit log. Network confinement on Linux via user+network namespaces. macOS experimental. Not security-reviewed yet.

## Demo script (60s)
1. Install agentweir.
2. Run demo agent; show a blocked tool call.
3. Approve a risky call.
4. View audit log; verify chain.

## FAQ
- Is it a sandbox? No, network reachability only by default.
- Does it inspect HTTPS? No, host/port only.
- Is it security-reviewed? Not yet.
- Telemetry? None.
- Platforms: Linux (full), macOS (experimental), Windows (WSL, untested).
