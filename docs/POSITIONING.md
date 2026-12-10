# Positioning and claims

Positioning sentence (use everywhere): **"Audit evidence and default-deny control
for AI coding agents."**

## One-line pitches (all variants of the above)

1. AgentWeir is audit evidence and default-deny control for AI coding agents.
2. AgentWeir records what an AI coding agent connected to, what was blocked, and
   what a human approved, in a log nobody can quietly edit.
3. AgentWeir sits between an AI coding agent and its tools, applies a default-deny
   policy, asks a human for risky calls, and writes a tamper-evident log.

## 60-second explainer (script)

- Problem: AI coding agents call tools and network hosts; a bad call can leak data
  or destroy state, and there is usually no record.
- AgentWeir sits between the agent and its tools, applies a default-deny policy,
  asks a human for named risky calls, and writes a tamper-evident log.
- Demo: a tool call is blocked; one is approved; the log shows both and verifies.
- Limits: network policy only by default, unless you use `--confine` on Linux
  or macOS. HTTPS content is not inspected. Not independently reviewed; no
  certification.

## Claims we will not make, and what to say instead

Each row is a sentence buyers hear from other vendors. Left is the claim we must
stop using; right is the tested sentence, and where the test lives.

| Do not say | Why it is false or unproven | Say this instead |
|---|---|---|
| "Intercepts every prompt" | The proxy sees host and port only. Prompt text is recorded only on the MCP path. | "Records MCP tool calls, prompt templates and sampling prompts when the agent goes through the proxy." |
| "Blocks data leaks" | HTTPS bodies are not inspected. File contents are stored as size and hash, never read. | "Blocks connections to hosts not in the policy, and records file writes by size and hash." |
| "Zero latency" | No benchmark exists for that claim. | "In-line: one local process, no second service and no extra network hop." |
| "Mathematically blocks it" / "guarantee" | There is no proof, only a rule and a test set. | "The rule is default-deny, and on Linux the kernel, and on macOS arm64 and Intel seatbelt, enforce the network limit." |
| "Stops prompt injection" | Nothing detects injected text. | "Limits where an injected instruction can connect, and which tools it can call." |
| "Finds shadow AI" | No cloud, SaaS or identity connectors. | "Sees the agents that run under it, and nothing else." |
| "SOC 2 compliant" / "NIST aligned" | No audit, no attestation, no accredited review. | "Maps each claim to NIST AI RMF and OWASP LLM items, and marks the gaps: `docs/COMPLIANCE_MAPPING.md`." |
| "Enterprise-grade" | Nothing measurable behind it. | "760 checks under sanitizers; not independently reviewed." |
| "Prevents data loss" | A program can tunnel through an allowed host. | "Denies every destination not listed, and shows what was denied." |

## What it is NOT

- Not a sandbox by default (use `--confine` on Linux or macOS for kernel-enforced network).
- Not an inspector of HTTPS content (host and port only).
- Not a prompt-injection detector, and not a data-loss prevention tool.
- Not independently reviewed or certified.
- Not a replacement for endpoint security or a SIEM.

## Name

Search the repo for "AgentWeir" / "agentweir". A rename touches README, docs,
cloud/web, package names, and the binary name. Keep the name unless a trademark
check fails (HUMAN item).
