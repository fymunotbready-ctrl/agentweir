# Positioning

Positioning sentence (use everywhere): **"Audit evidence and default-deny control for AI coding agents."**

## One-line pitches (all variants of the above)
1. AgentWeir is audit evidence and default-deny control for AI coding agents.
2. AgentWeir records what an AI coding agent connected to, what was blocked, and what a human approved, in a log nobody can quietly edit.
3. AgentWeir sits between an AI coding agent and its tools, applies a default-deny policy, asks a human for risky calls, and writes a tamper-evident log.

## 60-second explainer (script)
- Problem: AI coding agents call tools and network hosts; a bad call can leak data or destroy state, and there is usually no record.
- AgentWeir sits between the agent and its tools, applies a default-deny policy, asks a human for risky calls, and writes a tamper-evident log.
- Demo: a tool call is blocked; one is approved; the log shows both and verifies.
- Limits: network policy only by default (not a full sandbox); not independently security-reviewed; no compliance certification.

## What it is NOT
- Not a sandbox by default (use `--confine` on Linux for kernel-enforced network).
- Not an inspector of HTTPS content (host/port only).
- Not independently security reviewed or certified.
- Not a replacement for endpoint security or a SIEM.

## Name
Search the repo for "AgentWeir" / "agentweir". A rename touches README, docs, cloud/web, package names, and the binary name. Keep the name unless a trademark check fails (HUMAN item).
