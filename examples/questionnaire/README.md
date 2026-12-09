# A regulated workflow on top of the control layer

A vendor security questionnaire is a small, recognisable job: read the ticket,
draft answers, submit. It is also a job a bank or a law firm will not hand to an
agent without a record of what the agent did.

This example is the "car" for the engine. It is deliberately not a product:
there is no model here, no client data, and no advice. It shows the shape of a
regulated workflow that runs only through the proxy, and the evidence that comes
out of it.

```
./examples/questionnaire/run_demo.sh          # from the repo root, after make
```

What it runs:

1. `mcp-proxy` with `examples/questionnaire/policy.conf` on a session that makes
   three allowed tool calls and one `prompts/get`.
2. `verify` and `gate` on that log: exit 0.
3. A second session where the agent calls `export_database`. The policy denies
   it, the call never reaches the server, and `gate` exits 1.
4. `evidence --bundle` and `timeline` on the clean session.

What it shows, and what it does not:

- **Shown:** a tool call outside the policy is stopped before the server sees it,
  and the log that proves it verifies offline.
- **Shown:** the same tool name cannot be mistaken for an allowed one, because
  `deny_tool` matches the name the client sent.
- **Not shown:** that the answers are correct, that the agent cannot reach the
  model by another path, or that `deny_tool` cannot be bypassed by a server that
  exposes the same capability under a second name. `deny_tool` is name filtering.
- **Not shown:** anything inside HTTPS. The proxy sees host and port only.

To add kernel-enforced networking, run the agent with `agentweir run --confine`
on Linux and point the MCP client at `mcp-proxy` inside it. That changes the
network half only; the tool rules are the same.

Next: `examples/delivery/deliver.sh` turns a log like this into the pack you
send to a reviewer.
