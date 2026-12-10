# Capture layers: what agentweir sees, and what it cannot

Phases 2 and 3 add four ways for events to reach the log besides the network
proxy: an MCP proxy, command/file capture around `run`, an emit API for the
agent itself, and - on Linux - a kernel-enforced network namespace. This page
says exactly what each one records, how far its evidence goes, and where it
stops. The behaviours listed under "Tested" are covered by
`tests/test_phase2.py` and `tests/test_phase3.py`, both part of `make test`.

The log already carries a `confidence` label on every record. The rule is:

| Label | Meaning |
|---|---|
| `enforced` | a choke point decided this and the decision was carried out (the proxy refused it, or admitted it knowing the policy) |
| `observed` | agentweir saw it happen but could not have stopped it |
| `best_effort` | the program reported it about itself; nothing corroborates it |

Absence of a record is not proof that something did not happen. Every layer
below is a vantage point, and every vantage point has blind spots.

## 1. Network (`net.*`) — the proxy

Unchanged from Phase 1: an allowlist proxy that sets `HTTP_PROXY` and friends.
It sees the destination host and port, and for plain HTTP the method; it does not
see HTTPS content. A program that ignores proxy settings is not covered.

## 2. MCP (`mcp.*`, `tool.call`, `resource.read`) — `mcp-proxy`

```
agentweir mcp-proxy --policy policy.conf --log audit.jsonl -- python3 server.py
```

The MCP client talks to `mcp-proxy` over stdin/stdout as if it were the server;
`mcp-proxy` runs the real server and relays every message unchanged.

- **Recorded:** each `tools/call` (tool name, a canonical hash of the arguments,
  their size, a redacted preview of at most 200 characters), each
  `resources/read` (URI), each `prompts/get` (template name and argument hash),
  and each MCP **sampling request** (the prompt a server asks a model to read: a
  SHA-256 of the exact text, its size, and a redacted preview of at most 300
  characters), plus `mcp.start` and `mcp.exit`. Other requests — `initialize`,
  `tools/list` — are relayed without a record, so the log is an index of actions
  and prompts rather than a transcript.
- **The sampling record is one-way.** The hash lets two records be compared
  without the text being on disk; it does not show that the model read the text,
  and the model's answer is not recorded.
- **Decided:** `deny_tool` rules in the policy file, matching the tool *name*
  exactly or by a trailing `*` prefix. A denied call is answered with a JSON-RPC
  error and never reaches the server; those records say `enforced` / `deny`.
- **Not recorded:** model answers, tool results, resource contents, and any
  prompt that does not pass through this process (for example one sent straight
  from the agent to a model API).
- **Not covered:** a call that does not go through this process; the same
  capability exposed under a different tool name; anything the server does on its
  own after the call arrives. Name filtering is a speed bump, not a capability
  system.

Limits: one JSON-RPC message per line, at most 8 MiB. A longer message is
dropped and recorded as an error, never forwarded. An unparseable message is
forwarded in monitor mode and dropped in enforce mode; either way it is logged.
A tool name that is not valid UTF-8 is refused.

## 3. Command and files (`proc.*`, `file.*`) — `run --watch DIR`

```
agentweir run --policy policy.conf --log audit.jsonl --watch ./workdir -- ./agent
```

- **Recorded:** `proc.exec` (argv, capped at 32 arguments) before the fork, and
  `proc.exit` (code, signal flag, duration) after it. `proc.stdout` and
  `proc.stderr` capture the command's output (redacted, in chunks) while still
  showing it on the terminal. With `--watch`, a snapshot
  of the directory before and after: `file.write` for created or modified files
  and `file.delete` for removed ones, each with size and SHA-256.
- **Not recorded:** file *contents*. A write is a path and a hash. stdout and
  stderr are captured separately as `proc.stdout` / `proc.stderr` (redacted,
  chunked) while still being shown on the terminal.
- **Not covered:** writes outside the watched directory; changes made and undone
  between the two snapshots; files above 8 MiB are reported by size only (marked
  `"large": true`); after 20 000 entries the diff is marked incomplete by a
  `note` record; symlinks are recorded but never followed, so a link that points
  outside the tree does not pull its target into the capture.
- Records from this layer are `observed`: agentweir watched the directory, it did
  not prevent anything.

## 4. Self-reported (`layer: emit`) — `agentweir emit` and the SDKs

```
echo '{"type":"tool.call","decision":"allow","reason":"looked up the docs",
       "data":{"tool":"search","hits":3}}' | agentweir emit --log audit.jsonl
```

The Python SDK (`sdk/python/agentweir.py`) and Node SDK
(`sdk/node/agentweir.js`) are thin wrappers around this command. Inside
`agentweir run`, `AGENTWEIR_LOG`, `AGENTWEIR_SESSION`, `AGENTWEIR_AGENT` and
`AGENTWEIR_BIN` are exported, so the SDK needs no configuration.

- Every emitted record is `layer: "emit"`, `confidence: "best_effort"`, whatever
  the payload asks for. It is the program's claim, not a verified fact.
- Emittable types: `tool.call`, `tool.result`, `file.read`, `file.write`,
  `file.delete`, `proc.exec`, `proc.exit`, `resource.read`, `note`,
  `human.review`. Network types cannot be emitted: those facts come from the
  proxy.
- The log owns `v`, `seq`, `id`, `hash`, `prev`, `ts`, `session`, `agent`,
  `confidence` and `layer`. A payload that sets one of them is refused with an
  error rather than silently corrected, so an attempt to forge a verdict is
  visible. `data` must be a flat object of strings, numbers and booleans, at most
  4096 bytes once encoded; nested values are refused.

## 5. Kernel-confined network (`net.confine`) — `run --confine`, Linux

```
agentweir run --confine --policy policy.conf --log audit.jsonl -- ./agent
```

The command is forked into a new user and network namespace whose only
interface is loopback. A relay in that namespace listens on `127.0.0.1:PORT`,
takes the proxy connections the command makes, and hands each accepted socket to
the proxy in the outer namespace over `SCM_RIGHTS`. The proxy decides and logs
exactly as before.

- **Recorded:** one `net.confine` record when the namespace is ready, before the
  command starts: `layer: net`, `confidence: enforced`, `decision: allow`, the
  relay address, and `data` naming the mechanism. A start that fails produces no
  record and no command: `--confine` exits 2.
- **Enforced by the kernel:** everything else. A `connect()` from the command to
  the host's loopback, a private address, or the public internet fails with
  `ENETUNREACH` (to the host's own loopback it can be `ECONNREFUSED`, because the
  namespace's loopback is real but empty). Raw sockets, DNS calls and libraries
  that ignore proxy variables get the same answer.
- **Filesystem (best-effort, Linux 5.13+):** when Landlock is available, writes
  are allowed only in the current directory, /tmp and /dev; reads and execution
  work everywhere. A kernel without Landlock leaves this unconfined. Landlock
  does not cover processes, signals or Unix sockets, which are shared between
  namespaces, so a host service listening on one is still reachable.
- **Not covered:** files outside the write allowlist, processes and signals;
  filesystem Unix sockets (shared between namespaces); the command may kill its
  relay (losing the network, not gaining a route); a command that tunnels traffic
  through an *allowed* host is still allowed to that host; HTTPS content is
  still not inspected.
- The command appears as uid 0 inside its namespace (mapped to your uid
  outside), because that is what lets the namespace be configured at all. It has
  `CAP_NET_ADMIN` in its own namespace and cannot create a route out of it.

Availability: Linux with unprivileged user namespaces, or root. When the kernel
refuses, the run fails closed and `tests/test_phase3.py` skips with the kernel's
reason instead of pretending to pass.

## One chain, several writers

`run`'s proxy, `mcp-proxy` and each `emit` invocation can write to the same log at
the same time. Every append takes an advisory lock (`LOG.lock`), reads the current
tail, checks that record's own hash, and only then writes the next record. The
chain therefore stays single and contiguous, and a reader takes a shared lock so
a record being written is never mistaken for tampering.

What this does not do: it does not stop a writer that bypasses the lock. `verify`
still catches any edit, deletion, reordering or gap afterwards. The lock file is
created next to the log and can be deleted when the log is archived.

## Adversarial cases covered by the tests

- malformed JSON from the MCP client, in enforce and monitor mode;
- a 9 MiB MCP message (dropped, logged, server never sees it, log stays small);
- a tool name that is not valid UTF-8;
- a seeded credential in tool arguments (not stored, marker written);
- a filename containing a quote and a newline (escaped, one record, not two);
- a symlink pointing at `/etc/passwd` (recorded as a link, never followed);
- a 9 MiB file (size only, `"large": true`);
- a `--watch` directory that does not exist (refused);
- emitted payloads that try to set `confidence` or `seq`, emit a `net.*` type,
  nest data, or exceed the size limits (all refused, no record added);
- 20 emitters appending at once (contiguous `seq`, chain verifies);
- appending to a log that was edited (refused, nothing written);
- one end-to-end run where a proxy, an MCP proxy and an SDK emitter write to one
  log, then `verify` accepts it;
- 21 proxied connections from inside a network namespace while the same command
  tries (and fails) to reach the host's loopback and the public internet
  directly, then one chain that verifies;
- monitor mode inside a namespace: the proxy observes, the kernel still confines;
- `--confine` without a policy, and `--confine` on `proxy`: refused, exit 2;
- a command that cannot be executed inside the namespace: exit 127, recorded;
- `--watch` and `emit` inside the namespace: both still land on the same chain.

Not covered by any of this: a compromised program with write access to the log
directory can still delete and rebuild it. Ship the log and a signed checkpoint
somewhere the agent cannot write. See
[`log-threat-model.md`](log-threat-model.md).
