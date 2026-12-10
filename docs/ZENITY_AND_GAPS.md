# How Zenity works, and what "better" has to mean here

Researched December 2026 from Zenity's own platform pages and its Microsoft
Ignite announcement (17 Nov 2026). This file exists so "make the product much
better" has a target that can be checked, instead of a feeling.

## 1. How Zenity actually works

Zenity is an enterprise console, not a local tool. Its three stages:

**Surface — find and score what exists**
- *AI Observability*: a live inventory of agents across SaaS platforms,
  custom-built agents, and endpoint deployments, tracking which data each one
  touches. Covers tools, knowledge, MCP servers, automations, triggers, actions
  and instructions.
- *AISPM (posture)*: evaluates an agent's configuration and permissions against
  policy before it goes live.
- *AI Exposure Management*: validates which attack paths are actually exploitable,
  scores them, and produces a fix that can be applied in the runtime engine.

**Enforce — decide at the moment of action**
- *Runtime Boundaries*: evaluates every agent action in real time and allows,
  modifies, blocks, or shuts the agent down. One rule is meant to apply across
  every platform they cover.
- *Agentic IAM*: correlates Okta and Microsoft Entra identities with what the
  agent actually does, mapped to the OWASP Non-Human Identity Top 10, including
  shortcuts an IdP cannot see (for example a coding agent hardcoding a static key).

**Detect — read the whole sequence**
- *AIDR*: breaks an interaction into steps — user message, trigger, retrieval,
  tool call, agent handoff, agent-to-agent request — groups them by thread, and
  maps findings to OWASP LLM and MITRE ATLAS.
- MCP: servers from their inventory or public registries, a gateway URL you
  register, every request/tool call/response visible, tool-level allow/modify/block
  per agent, user or team.
- Output goes to Microsoft Sentinel, and coverage extends across Copilot,
  Copilot Studio, Agent Builder, Foundry and Claude Enterprise in M365.

**How it is delivered and sold:** a hosted console that connects to your SaaS,
cloud and identity providers through APIs, plus endpoint coverage, with a gateway
for MCP traffic. Reached through "Get a demo"; enterprise contracts, priced per
agent or per discovered resource.

## 2. Where Zenity is genuinely strong (do not pretend otherwise)

- Breadth of SaaS/cloud discovery. They have hundreds of connectors; a local
  binary cannot enumerate your Salesforce org.
- Identity correlation against Okta/Entra. Needs those APIs, i.e. their console.
- Attack graphs and exposure scoring across an estate.
- SIEM integration, Microsoft co-selling, brand, and a sales team that gets
  meetings with CISOs.
- Money and time. They can afford all of the above.

Claiming a two-person project is "better" at any of these would be false, and a
buyer who has seen a demo would catch it in one question.

## 3. The structural holes in that model

These are not insults; they are consequences of the architecture, and each one is
somewhere a local, verifiable tool can be measurably ahead.

1. **Their inventory is their data plane.** To see your agents they must be
   connected to your cloud, SaaS and identity providers. The evidence about your
   agents lives in their console. Regulated buyers dislike that; some cannot do it
   at all.
2. **"One rule everywhere" only where a connector exists.** Enforcement is bounded
   by integration coverage. An agent on a developer's laptop in a stack they do not
   support is invisible until it does something.
3. **A dashboard is not evidence.** Screenshots and console views are assertions by
   the vendor. There is no artefact a customer can hold, offline, that a third
   party can independently check without the vendor's software.
4. **Nothing for the small team.** Demo-gated, enterprise-priced, per-resource
   pricing. A 15-person company running coding agents has no path in.
5. **MCP governance requires routing traffic through them.** Register a gateway URL
   and agents keep working — but that means their path, their availability, their
   data.

## 4. Five things to build, in order, to be actually better

Each has an acceptance test; a feature is not done until the test exists.

### 4.1 Offline-verifiable evidence bundle — **built**
`agentweir evidence LOG --bundle FILE.zip` writes a zip containing the JSONL log
and every rotated file, the checkpoint if one exists, the HTML report if one was
asked for, a `README.md` with the exact commands, and `verify.py` — a single
standard-library Python file that needs nothing of agentweir.
- AC: met in `tests/test_evidence.py` (51 checks). With only `python3`,
  `verify.py` prints the record count and chain head; a one-byte edit exits 1 and
  names the record; truncation against a checkpoint exits 1; **no checkpoint exits
  3 and prints `UNVERIFIABLE`**, never 0; a signed checkpoint checked without the
  key exits 1; rotated segments are walked oldest-first and the count matches
  `agentweir verify`.
- The zip is written store-only (no compression library), so the binary gains no
  dependency. `tools/verify_bundle.py` is the source of the shipped verifier;
  `scripts/embed_verifier.py` embeds it and a test fails if the two drift.
- Why it wins: this is the one thing a console cannot give you. You can hand it to
  an auditor, a customer, or a court, and they check it themselves.

### 4.2 Enforcement that does not depend on the agent cooperating — **built and verified on macOS arm64 and Intel**
`--confine` gives kernel-enforced network egress on Linux. On macOS it now
applies a seatbelt profile through `/usr/bin/sandbox-exec`: outbound is allowed
only to the proxy's loopback port, the child execs the absolute path, the run
fails closed (exit 2) if the profile cannot be written or sandbox-exec is
missing, and a `net.confine` record with `confidence: enforced` is written
before `proc.exec`. `agentweir confine-profile` prints the exact profile on any
OS, and `tools/macos-confinement.sb` is a copy.
- AC: met on Linux in `tests/test_phase3.py`, and on macOS arm64 and Intel in
`tests/test_macos_confine.py`, which CI runs on `macos-latest` and
`macos-15-intel` (green on commit `4f3ba57`): a direct socket to 1.1.1.1 is denied by the sandbox, a proxied
request works, exactly one `net.confine` record says `confidence: enforced`
before `proc.exec`, no `net.connect` exists for 1.1.1.1, and the chain verifies.
The profile text is checked on every OS (deny by default, exactly two outbound
rules, both for the proxy port, no wildcard, bad proxy refused). `make test`
runs the macOS script too when the host is macOS. Not covered: macOS versions
other than the two CI runners, and the parts of "What to test on a Mac" in
`docs/macos-confinement.md` that CI does not touch (normal agent work, read-only
`/tmp`, MCP and `emit` under the sandbox).

### 4.3 Local step-level timeline with causal links — **built**
`agentweir timeline LOG [--json] [--session ID]` orders proc/file/net/MCP
records per session and adds the causal edges the log supports. Two kinds, kept
apart on purpose: `connection` (a `net.connect` and the `net.close` with the same
proxy connection id) is a recorded fact; `step` (a `tool.call` and the records
that follow it in that session before the next tool call) is inferred from order
and labelled `inferred`, because the log carries no parent pointer. It reads a
log only when the chain verifies, and exits 3 instead of drawing a graph from an
edited chain. Offline, no cloud, no clock or path in the output.
- AC: met in `tests/test_timeline.py` (68 checks). `examples/timeline/audit.jsonl`
  (two sessions, two connections, a denial, a best_effort record) produces
  `examples/timeline/timeline.json` byte for byte; two runs, and a second
  timezone and locale, agree byte for byte; the tested output has no clock
  reading and no path of the log. `docs/timeline.schema.json` is the published
  schema and the test validates every document against it with a small validator
  that refuses a schema keyword it does not understand. Exit 3 on an edited log
  prints nothing on stdout, and 2 covers a missing log or bad usage. The
  output contains only record values in a fixed order (no `time()`, no locale,
  no pointer addresses), and the `build-test` job in `.github/workflows/ci.yml`
  regenerates the document from the same fixture on `macos-latest` and
  `macos-15-intel` and fails the run, printing the diff, if it is not
  byte-identical to the golden file. The cross-platform half is therefore
  executed in CI rather than asserted; locally it was built and run on Linux
  x86_64, and the macOS result is whatever that job reports.

### 4.4 Signed, diffable policy bundles — **built**
`agentweir policy keygen`, `policy sign`, `policy verify`, `policy diff OLD NEW`
so one policy reaches 500 laptops with no server, and a change can be reviewed as
a diff.
- A bundle is one canonical JSON line: the exact policy bytes (hex), their
  SHA-256, and an Ed25519 signature over the digest, the bundle name and the
  creation time. Verification needs only the bundle and the signer's public key.
  The embedded policy is re-parsed with the same fail-closed rules as a file, so
  a signed bundle cannot carry a key the parser would reject.
- AC: met in `tests/test_policy_bundle.py` (49 checks). A bundle edited after
  signing exits 1 with the offending field named (`sha256` for a changed policy,
  the signature for a changed timestamp or `sig`); reformatting, a missing
  `--pub`, a wrong key and a plain policy file offered as a bundle are refused;
  an unsigned bundle exits 3 and prints `UNPROVEN` (its digest is self-consistent
  but anyone could have written it), never 0; `diff` lists
  added, removed and changed rules (mode, allow, ports, private hosts, methods,
  tools, approval tools) and exits 1 on any change, 0 when only comments differ;
  a rollback is a signed bundle too, so it still verifies and only `diff` shows
  it; the RFC 8032 vectors run in `agentweir selftest`.
- Ed25519 is a subset of TweetNaCl (public domain, cited in `src/ed25519.hpp`),
  not a new dependency: SHA-512, field arithmetic and the signing code are in the
  tree, and the unused Salsa20/Poly1305/crypto_box parts are not shipped.

### 4.5 Evidence as a merge blocker — **built**
`agentweir gate LOG --policy P` exits non-zero when the log contradicts the
approved policy (unexpected host, denied tool, large write, best-effort-only
records), usable as a CI step.
- Two rules, because either vantage point can see a contradiction: a record the
  proxy marked blocked (`deny` / `monitor_would_deny`), and a record the policy
  approved *now* would deny, which catches a log written under a looser policy
  than the one merged. Large writes and `best_effort` records are findings on
  their own: their contents cannot be checked, so a green build cannot sign them
  off. `gate` reads the log and the policy only, and never writes to the log.
- Exit codes: 0 pass, 1 policy findings, 2 usage or unreadable input, **3 the log
  failed its own verification** (no judgement is made at all). A CI step can
  therefore tell "the agent did something outside the policy" from "this log
  cannot be trusted".
- `--policy` also takes a signed bundle: the gate verifies it with the same code
  `policy verify` uses, prints the bundle name and digest it applied, and exits 3
  (`UNPROVEN`) when the bundle is unsigned, was edited after signing, or was
  signed by a key other than `--pub`. `--require-signed` extends that to a plain
  policy file, so a CI job can demand provenance instead of trusting a path.
- AC: met in `tests/test_gate.py` (90 checks): exit 0 for a matching log, exit 1
  for an unexpected host, a disallowed port and method, a denied tool, a large
  write, a best-effort record and a recorded block under a since-widened policy,
  exit 2 for a missing log, missing policy, bad policy and bad usage, exit 3 for
  a tampered log (and the four codes are shown to be distinct); a signed bundle
  passing and still failing a contradicting log, an unsigned bundle exiting 3,
  an edited bundle naming `sha256`, the wrong public key, and
  `--require-signed` refusing a plain file while a plain file without the flag
  still works; `--summary`
  markdown with a findings table, appended rather than overwritten; the log is
  left byte-identical. One check runs the real proxy and one the real `emit`
  path, so the gate is not only tested on synthetic records. The action wrapper
  is `actions/agent-gate/action.yml` (composite, re-raises the exit code) and
  `examples/gate/` holds the fixtures `ci.yml` gates.

## 5. The quality bar, stated as numbers

"Much better" is only credible if it is countable. Targets for v0.4, with the
state on 2026-12-10:

- Test count above 300: **met** (760, with ASan/UBSan and TSan).
- **Zero** outbound connections from the tool: **not met.** A source review only;
  there is no no-route test and no binary symbol check.
- Reproducible build: **not met.** Same source and flags are not yet shown to
  produce the same SHA-256.
- Four-platform matrix in CI: **partly met.** Linux x86_64, macOS arm64 and macOS
  Intel run. Linux arm64 is built by the release workflow but not run in CI.
- A fuzz target per parser with a recorded corpus and CPU-hours: **partly met.**
  `make fuzz` covers policy, redaction, audit chain and proxy. No CPU-hour total
  is recorded.
- Independent verifier implementations in two languages: **met.** Python and Node
  agree on chain head for the same fixtures.

## 6. What "better than Zenity" can and cannot mean

**Can:** more provable (offline-verifiable evidence rather than console
assertions), more local (no data leaves the machine), broader enforcement on the
machine it runs on (kernel, not a connector), cheaper to adopt (no demo, no
contract to try it), and auditable by the customer instead of trusted.

**Cannot, in year one:** wider SaaS inventory, Okta/Entra correlation, estate-wide
attack graphs, SIEM co-selling, brand, or sales reach.

Write the first list on the site and never imply the second. The comparison table
in `docs/COMPARISON.md` is the place to keep that honest, with dates and sources.
