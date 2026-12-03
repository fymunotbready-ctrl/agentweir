# Positioning (Stage 0)

Three candidate one-line pitches:

1. AgentWeir lets platform engineers control what AI agents can do with tools, with approvals and a tamper-evident audit trail.
2. AgentWeir lets security engineers gate risky agent tool calls behind human approval and record every decision.
3. AgentWeir lets AI developers run agents under a policy that blocks dangerous tool calls and logs what happened.

60-second explainer (script):
- Problem: agents call tools; a bad call can leak data or destroy state.
- AgentWeir sits between the agent and its tools, applies a policy, asks a human for risky calls, and writes a tamper-evident log.
- Demo: a tool call is blocked; one is approved; the log shows both.
- Limits: network policy only by default; not a full sandbox; not security-reviewed yet.

Name occurrences: search the repo for "AgentWeir" / "agentweir". A rename would touch README, docs, cloud/web, package names, and the binary name. Keep the name unless trademark check fails.
