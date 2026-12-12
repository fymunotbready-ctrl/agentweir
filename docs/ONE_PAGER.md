# One page for the buyer

Paste this into an email, a PDF, or the first slide of a call. It is short on
purpose. Every sentence is checkable.

---

## AgentWeir: what your AI coding agent did, and proof it was not edited

**The problem.** An AI coding agent runs commands, reads files, calls MCP tools
and opens network connections on a developer's machine and in CI. When someone
asks "what did it touch last week, and can you prove the record is real", most
teams have a chat transcript and no answer.

**What this is.** One binary that sits next to the agent. It applies a
default-deny host allowlist, records every connect, tool call, command and file
write into one hash-chained log, and on Linux and macOS can make the network
limit kernel-enforced. The record can be checked offline by a third party, with
no account and no install.

**What you get in the first week.**

- A host list the agent actually needed, and a policy you review line by line.
- A blocked request on your own machine, in about fifteen minutes.
- A CI gate that fails the build when the agent reaches a host outside the policy.
- An evidence bundle: the log, a signed checkpoint, an HTML report that prints
  its own limits, and two standalone verifiers.

**What it costs.** The binary is free for internal use at any size, no seat limit
(FSL-1.1-MIT). Team features and support start at $4,900/year. A two-week pilot
or a one-week evidence pack ($300–600) is the usual first step, by invoice.

**What it does not do.** It is not a sandbox by default. It does not inspect
HTTPS content. It has no cloud or SaaS connectors, so it sees the agents that run
under it, not every agent in the company. It has no SOC 2 and no independent
review. Do not rely on it to protect anything valuable yet.

**Why you might still want it.** If your question is "what did the agent do, and
is the record real", this answers it in fifteen minutes, on your machine, with
nothing leaving your network. That is a different product from a console that
needs a connector deployment and a five-figure contract.

**Next step.** Reply with one repository that runs an agent, and I will send the
exact commands for your setup. Fifteen minutes, no call required.

fymunotbready@gmail.com · https://fymunotbready-ctrl.github.io/agentweir/
