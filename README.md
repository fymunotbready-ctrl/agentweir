# agentweir

> **Audit evidence and default-deny control for AI coding agents.**
>
> AgentWeir records what an AI coding agent connected to, what was blocked, and what a human approved, in a tamper-evident log. It is a default-deny control layer, not a sandbox, and it is not independently security reviewed.
>
> **What this does NOT do:** by default `run` relies on proxy env vars (programs that ignore them bypass it; use `--confine` on Linux or macOS for kernel-enforced network); HTTPS content is not inspected; the audit log detects edits/deletions/reordering but someone with full write access can rebuild or truncate it without a signed checkpoint held elsewhere; `deny_tool` is name filtering; `emit` records agent claims (best_effort), not evidence; not independently security reviewed; no compliance certification. Full list: `docs/KNOWN_LIMITS.md`.

![ci](https://github.com/fymunotbready-ctrl/agentweir/actions/workflows/ci.yml/badge.svg)

> **Status: early prototype (v0.4.0). Not security-reviewed and not audited. Do not rely on it to protect anything valuable yet.** Bug reports and honest feedback are very welcome: open an issue.

Records which servers a program connects to, helps you turn that record into an allowlist, and blocks everything else. Built for AI agents and coding assistants; works with any program that respects proxy settings.

**How it relates to commercial agent-security platforms.** Zenity, Clutch, Entro, Reco, Hush and Asymptote sell enterprise consoles that connect to your SaaS, cloud and identity providers through APIs, priced per discovered resource or in five- to six-figure annual contracts, and reached through a sales demo. AgentWeir is the local counterpart: one binary next to the agent, a default-deny host allowlist, and an audit log you can verify offline with no account and no telemetry. It is source-available, not free for commercial resale (see [License](#license)). The dated, sourced comparison of what each one actually sells, and where this is deliberately weaker, is in [`docs/COMPARISON.md`](docs/COMPARISON.md).

The install one-liner, the verified demo and the full limits list are also on the project page: [fymunotbready-ctrl.github.io/agentweir](https://fymunotbready-ctrl.github.io/agentweir/). What is free and what is sold is on the [pricing page](https://fymunotbready-ctrl.github.io/agentweir/pricing.html); the reviewer-facing summary of data handling, access and the honest gaps is on the [trust page](https://fymunotbready-ctrl.github.io/agentweir/trust.html).

## Install

### One command

Linux (x86_64 or arm64) and macOS (Apple silicon or Intel). The script downloads the release for your machine, verifies it against the published SHA-256 checksums, and only installs it if the checksum matches:
```
curl -fsSL https://raw.githubusercontent.com/fymunotbready-ctrl/agentweir/main/install.sh | sh
```
Pin a release with `AGENTWEIR_VERSION=v0.4.0`; install without sudo with `PREFIX=$HOME/.local`. It needs `curl`, `tar` and `sha256sum` or `shasum`. Read `install.sh` before piping it into a shell, as with any installer.

### From source

Building downloads nothing. It needs a C++17 compiler and `make`.

**Linux** (Debian/Ubuntu shown; use your own package manager otherwise)
```
sudo apt install g++ make curl
```

**macOS**
```
xcode-select --install
```
This installs the compiler, `make` and `curl`. macOS arm64 and Intel build and pass the test suite in CI. If the build fails, please open an issue with the error.

**Windows**
agentweir uses Unix networking and does not build natively on Windows. Use WSL2 (Windows 10/11): open PowerShell as administrator, run `wsl --install`, restart, open the Ubuntu app, then follow the Linux steps above inside it. (Not tested on WSL yet; please report problems.)

**Then, on all three:**
```
git clone https://github.com/fymunotbready-ctrl/agentweir
cd agentweir
make
./agentweir selftest        # should print only PASS lines
```

## Try it

**Watch the recorded demo:** <https://youtu.be/phzror3cAQA> (YouTube, 90 seconds). It shows the tool on a first run. The commands below are the same steps as text, so you can check each one yourself.

### 15-second demo (recording script: scripts/demo-recording.sh)
```
agentweir selftest && agentweir init && agentweir demo
```

### 60-second demo that ends with evidence you can verify
A request to `example.com` and a request to the cloud metadata address are both blocked, then the log is reported on, turned into an HTML report, verified, edited on purpose to show detection, and checkpointed so truncation is detectable. Every command below was run as written:
```
agentweir init --preset claude-code policy.conf          # starting allowlist; review every line
agentweir run --policy policy.conf --log audit.jsonl -- \
  sh -c 'curl -sS -m 3 -o /dev/null https://example.com; curl -sS -m 2 http://169.254.169.254/'
agentweir report audit.jsonl                              # allowed / blocked / would-block per host
agentweir evidence audit.jsonl --out report.html          # shareable report with the limits printed on it
agentweir verify audit.jsonl                              # chain valid
agentweir evidence audit.jsonl --bundle evidence.zip      # log + checkpoint + verify.py + verify.js
unzip -q evidence.zip -d evidence && python3 evidence/verify.py
unzip -q evidence.zip -d evidence && node evidence/verify.js
```
Tamper with one record and `verify` fails with `hash mismatch (record was modified)`. Create a key (`head -c 32 /dev/urandom > key.txt`), run `agentweir checkpoint audit.jsonl --key key.txt`, cut records off the end, and `verify --key key.txt` reports the truncation instead of passing.

**The bundle is the part you can hand to somebody else.** It is a zip of the log, its rotated files, the checkpoint, the HTML report, `verify.py` and `verify.js`. Both verifiers are single files with the same rules; one needs only `python3`, the other only `node`, and neither needs agentweir, the source, or a network connection. They unzip it and run `python3 verify.py` (or `node verify.js`): exit 0 means the chain is valid and the checkpoint matches, 1 means it does not (the message names the record), and 3 means the chain is self-consistent but there is no checkpoint, so cut-off records cannot be ruled out. 3 is unproven, not a pass. A signed checkpoint additionally needs the key file, which is deliberately **not** in the bundle.

### 1. See a connection get blocked
The example policy allows only a few package hosts, so a request to `example.com` is blocked:
```
./agentweir run --policy policy.example.conf --log demo.jsonl -- curl -sS http://example.com
```
You should see `agentweir: BLOCKED example.com:80 - host not in allowlist`, and curl will print the same refusal.

### 2. Watch what a program touches, then draft a policy
Monitor mode logs everything and blocks nothing:
```
sed 's/^mode = .*/mode = monitor/' policy.example.conf > monitor.conf
./agentweir run --policy monitor.conf --log watch.jsonl -- sh -c "curl -s -o /dev/null https://pypi.org; curl -s -o /dev/null https://example.com"
./agentweir report watch.jsonl                    # table of hosts it contacted
./agentweir suggest watch.jsonl > mypolicy.conf   # draft allowlist; REVIEW every line
./agentweir verify watch.jsonl                    # confirm the log was not edited
```
`report` shows `pypi.org:443` as allowed and `example.com:443` as would-block, because only pypi.org is in the example policy. Use your own agent or script in place of the `sh -c ...` part: everything after `--` is the command to run. When the draft policy looks right, run it in enforce mode with `--policy mypolicy.conf`.

## Other ways to run it

### Docker
The image is published to GitHub Container Registry on every tag and every push to `main`, and CI runs `agentweir version` inside it:
```
docker pull ghcr.io/fymunotbready-ctrl/agentweir:latest
docker run --rm ghcr.io/fymunotbready-ctrl/agentweir:latest version
```
Or build it yourself from this source:
```
docker build -t agentweir .
docker run --rm agentweir version
```
By default the image runs as a proxy. Publish the port on localhost only: `docker run --rm -p 127.0.0.1:8899:8899 ghcr.io/fymunotbready-ctrl/agentweir:latest`. The image is built from this source and runs as a non-root user. The `docker compose` example is still untested on the maintainer's side: please report problems.

**Container enforcement (stronger than the environment-variable mode).** `examples/docker-compose.yml` puts your agent on a network with no route to the internet; its only way out is through agentweir, so it cannot bypass the proxy by ignoring proxy settings:
```
cd examples
docker compose up --build --abort-on-container-exit
docker compose logs proxy      # look for BLOCKED
```

### GitHub Action: scan agent and MCP configs on every pull request
```yaml
- uses: actions/checkout@v4
- uses: fymunotbready-ctrl/agentweir/actions/agent-scan@v0.4.0   # pin a release tag
  with:
    path: .
    fail-on-high: true
```
The scan is read-only, uses only the Python standard library, and writes a summary to the job page.

### Homebrew
The tap is not published yet. The formula lives in `packaging/homebrew/agentweir.rb` and builds from the source archive of the tagged release:
```
brew install --build-from-source ./packaging/homebrew/agentweir.rb
```
The one-time steps to publish the tap, and the automatic update on later tags, are in `RELEASING.md`; once published it is `brew tap fymunotbready-ctrl/agentweir && brew install agentweir`.

## Commands

| Command | What it does |
|---|---|
| `run --policy FILE [--log FILE] [--watch DIR] [--confine] -- CMD...` | Runs CMD with its web traffic going through agentweir; `--watch` also records file changes in DIR, `--confine` (Linux) makes the network limit kernel-enforced |
| `mcp-proxy [--policy FILE] [--log FILE] -- MCP-SERVER...` | Relays MCP over stdio, records tool calls, enforces `deny_tool` |
| `emit --log FILE` | Appends the agent's own event (JSON on stdin); the SDKs wrap this |
| `evidence LOGFILE [--out HTML] [--bundle ZIP] [--from DATE] [--to DATE]` | Report of the log, and/or a zip with the log, checkpoint and a standalone `verify.py`; `--from`/`--to` scope the report to a date range (retention/export pack) |
| `export LOGFILE [--from DATE] [--to DATE] [--out HTML] [--bundle ZIP]` | Alias for `evidence` with a date range: produce an immutable bundle for a retention period |
| `retain LOGFILE --before DATE [--out FILE] [--dry-run]` | Prunes records older than DATE into a new log; a dry-run prints the plan and writes nothing. The retained chain still verifies from its first record |
| `fleet SOURCE... [--key FILE] [--out HTML]` | One row per log or evidence bundle: records, sequence span, chain head, checkpoint state and verdict. Never merges chains. Exit 3 if any source fails or is unproven |
| `gate LOGFILE --policy FILE\|BUNDLE [--pub KEYFILE] [--require-signed] [--summary FILE]` | CI check: exit 0 only if the log verifies and matches the policy; a signed bundle is verified first, and `--require-signed` refuses a plain file. Findings are printed, and appended as markdown with `--summary` |
| `timeline LOGFILE [--json] [--session ID]` | One ordered view of the log per session, with the causal edges the records support; `--json` follows [`docs/timeline.schema.json`](docs/timeline.schema.json) |
| `report LOGFILE` | Hosts contacted: allowed, blocked, would-block, plus a summary of proc/file/tool events |
| `suggest LOGFILE` | Drafts a policy from what was observed |
| `hall LOGFILE` | Supervisory scan: flags blocked connections, denied tools, deletions, best-effort records |
| `check --policy FILE HOST:PORT` | Explains whether a destination would be allowed (no network used) |
| `verify LOGFILE [--key FILE]` | Checks the hash chain across rotated files, and the checkpoint if there is one |
| `checkpoint LOGFILE [--key FILE]` | Signs the chain as it stands now, so later truncation is detectable |
| `policy keygen [--out FILE]` | Creates an Ed25519 signing key (mode 0600) and prints the public key to distribute |
| `policy sign FILE [--key KEYFILE] [--out BUNDLE]` | Writes a policy bundle: the exact policy bytes, their SHA-256, and a signature when a key is given |
| `policy verify BUNDLE --pub KEYFILE` | Checks a bundle offline: digest, canonical form, embedded policy, signature; exits 3 if the bundle is unsigned |
| `policy diff OLD NEW` | Semantic diff of two policies or bundles; exit 1 when any rule changed |
| `redact [--check]` | Shows what the log's secret filter does to text on stdin |
| `proxy --policy FILE` | Runs just the proxy, so you can point tools at it yourself |

Policy files are a few `key = value` lines (see `policy.example.conf`). Everything not listed is denied. Blocked connections print a visible `agentweir: BLOCKED host:port - reason` line, because many tools only show a confusing error.

### Signed, diffable policy bundles

One approved policy can reach many machines without a server:

```
agentweir policy keygen --out team.key                  # 0600; prints the public key
agentweir policy sign policy.conf --key team.key --out policy.bundle
agentweir policy verify policy.bundle --pub team.pub    # exit 0 only if it is intact
agentweir policy diff old.bundle new.bundle             # exit 1 if any rule changed
```

A bundle is one JSON line holding the policy bytes, their SHA-256, and an Ed25519
signature over the digest, the bundle name and the creation time. Verification
needs the bundle and the **public** key: no server, no shared secret, no
agentweir build. The embedded policy is re-parsed with the same fail-closed
rules as a file on disk, so a correctly signed bundle cannot carry a key the
parser would reject. Any edit after signing fails, and the message names the
field: a changed policy fails on `sha256`, a changed timestamp or signature on
the signature. A bundle signed without `--key` is unsigned: `policy verify`
prints `UNPROVEN` and exits **3**, because a digest anyone can rewrite is not
proof of approval. Exit codes are 0 verified (signed), 1 failed or edited, 2
usage, and 3 unsigned: an unproven bundle is never a pass for a CI step.

`policy diff` compares meaning, not formatting: added and removed `allow`,
`allow_ports`, `allow_private`, `deny_method`, `deny_tool` and `approval_tool`
rules, plus `mode`, printed as `+`/`-` lines. A rollback is not blocked, because an
older bundle is still a signed bundle; review the diff before approving one.

This is control-plane evidence: it records who approved which rules, not that a
machine obeyed them. The log and the evidence bundle are what cover that.

### Gate the merge on the log

`agentweir gate` is the policy check a CI job can act on: the log must verify,
and nothing in it may contradict the approved policy.
```
./agentweir gate audit.jsonl --policy policy.conf               # 0 / 1 / 2 / 3
./agentweir gate audit.jsonl --policy policy.conf --summary "$GITHUB_STEP_SUMMARY"
```
It exits 1 on a connection to a host or port the policy does not allow (whether
the proxy blocked it or only recorded that it would have), on a tool the policy
denies, on a record the log marks as blocked, on a file write marked large (its
contents were never hashed), and on any `best_effort` record, which is the
program's own claim rather than something agentweir observed. Exit codes are
**0** pass, **1** policy findings, **2** usage or unreadable input, **3** no
judgement: the log failed its own verification, or the policy cannot be shown to
be approved. 3 is neither a pass nor a policy verdict: it means there is nothing
trustworthy to judge. `--summary FILE` appends a markdown section, findings table
included, for `$GITHUB_STEP_SUMMARY`.

`--policy` also takes a **signed policy bundle**, checked by the same code
`policy verify` uses, so a merge can be gated on the policy that was actually
approved rather than on whatever sits at a path:
```
./agentweir policy sign policy.conf --key team.key --out policy.bundle
./agentweir gate audit.jsonl --policy policy.bundle --pub team.pub --require-signed
```
An unsigned bundle exits **3** (`UNPROVEN`), a bundle edited after signing exits
3 and names the field, and a bundle signed by a key other than `--pub` exits 3:
in each case the gate has no trusted policy, so it makes no judgement. The gate
prints the bundle name and digest it used, so the run says which rules it
applied. `--require-signed` refuses a plain policy file the same way, which is
what a CI job wants; without those flags a plain file still works, for local use.

`actions/agent-gate` wraps it, annotates the failure on the job page and
re-raises the exit code instead of swallowing it:
```yaml
- uses: actions/checkout@v4
- run: make
- run: ./agentweir run --policy policy.conf --log audit.jsonl -- your-agent ...
- uses: ./actions/agent-gate   # or fymunotbready-ctrl/agentweir/actions/agent-gate@v0.4.0
  with:
    log: audit.jsonl
    policy: policy.conf
    binary: ./agentweir
```
The gate reads the log; it does not re-run the agent, so it shows what happened,
not what would happen. It cannot see records that were cut off before anyone
checked (a signed `checkpoint` is what makes truncation visible), and it cannot
check the contents of a file recorded by size alone. `examples/gate/` has two
fixture logs and a policy: one passes, one names an unexpected host.

### Read the step timeline

`agentweir timeline` turns a verified log into one ordered view per session, with
the causal edges the records support. `--json` is the machine-readable form, and
[`docs/timeline.schema.json`](docs/timeline.schema.json) is its published schema.
```
./agentweir timeline audit.jsonl            # readable steps and edges
./agentweir timeline audit.jsonl --json     # the same, as a schema-valid document
./agentweir timeline audit.jsonl --json --session sess_1234
```
There are two edge kinds, and the document states which is which rather than
flattening them into one:

- `connection` (basis `conn`, confidence `recorded`): a `net.connect` and the
  `net.close` carrying the same connection id, written by the proxy itself.
- `step` (basis `order`, confidence `inferred`): the records that follow a
  `tool.call` in the same session before the next one. The log has an order but
  no parent pointer, so this edge says "this happened in the step that tool call
  opened", never "the tool call caused it". Activity before the first tool call
  is not attributed to anything, and nothing crosses a session boundary.

Exit codes: **0** a timeline, **2** usage or unreadable log, **3** the log
failed its own verification. An edited chain is not rendered as a timeline at
all, because a graph drawn from a rewritten log would be a claim, not a record.
The document holds only values taken from the records, in a fixed key order, with
no clock reading, no absolute path of the log and no locale-dependent
formatting, so the same log yields byte-identical output:
`examples/timeline/timeline.json` is the golden document for the checked-in
fixture and the tests compare it byte for byte; the `build-test` job also
regenerates it on both macOS runners and fails, printing the diff, on any byte
difference.

## What it does
- Default-deny allowlist by hostname (exact or `*.suffix`) and port.
- Blocks hosts that resolve to private or internal addresses (for example cloud metadata at 169.254.169.254) unless explicitly allowed. It connects only to the addresses it vetted, so DNS tricks cannot swap the target.
- Rewrites the Host header so a client cannot name one host in the URL and another in the header.
- Optional per-verb blocking for plain HTTP.
- Hash-chained JSONL audit log. Each connection writes two records (open and close); `report` counts only the open ones.
- Makes no network connections of its own and sends no telemetry. It writes only the log file you name.

## The event log

One JSONL file, one hash chain, schema v2: `v`, `seq`, `id`, `ts`, `session`,
`agent`, `type`, `layer`, `confidence`, `decision`, `rule`, `reason`, the network
fields for `net.*` events, optional `data`, `prev` and `hash`. `seq` is global and
does not restart.

- **Redaction.** Credential-shaped values (GitHub, OpenAI, AWS, Slack, Google and
  GitLab tokens, JWTs, bearer tokens, `name=value` secrets, PEM key blocks) become
  `[REDACTED:<hash prefix>]` before the record is written, so the same secret is
  still correlatable but never stored. `agentweir redact < file` shows the filter.
  It is pattern matching, not a guarantee: a secret in an unusual shape can get
  through.
- **Rotation.** `--rotate-bytes` (default 64 MiB) and `--keep` (default 5) rotate
  the log; the chain continues across the files and `verify` walks them in order.
- **Checkpoints.** `agentweir checkpoint LOG --key FILE` records "the chain held N
  records and ended with hash H" and signs it. Without one, cutting off the newest
  records cannot be detected; with one it is reported.
- Naming a session and agent (`--session ID --agent NAME`) puts them on every
  record, so one run can be told apart from another in a report.

What the log can and cannot detect is spelled out in
[`docs/log-threat-model.md`](docs/log-threat-model.md), and every statement there
has a test.

## Capture: tools, commands, files, and what the agent says

```
agentweir run --policy p.conf --log audit.jsonl --watch ./work -- python3 agent.py
agentweir mcp-proxy --policy p.conf --log audit.jsonl -- python3 server.py
echo '{"type":"note","reason":"done"}' | agentweir emit --log audit.jsonl
```

| Layer | Records | Confidence |
|---|---|---|
| network (proxy) | `net.connect`, `net.close`: host, port, method, bytes | `enforced` |
| MCP (`mcp-proxy`) | `tool.call` (tool, argument hash, redacted preview), `resource.read`, `mcp.start`/`mcp.exit` | `enforced` where a `deny_tool` rule applies, otherwise `observed` |
| command/file (`run --watch`) | `proc.exec`, `proc.exit`, `proc.stdout`, `proc.stderr`, `file.write`, `file.delete` (path, size, SHA-256) | `observed` |
| agent-reported (`emit`, SDKs) | the events the agent chooses to report | `best_effort` |

With `run --confine` the network row is backed twice: the proxy decides, and the
kernel guarantees the proxy is the only way out.

All four can write to the same log at the same time: every append takes a lock
and continues the one chain, so `verify` covers the whole run. What each layer
misses is written down in [`docs/capture.md`](docs/capture.md) — briefly: MCP
calls that do not go through the proxy, file writes outside the watched
directory or between the two snapshots, file contents (never stored), and an
agent's own reports (never trusted).

The Python and Node SDKs are thin wrappers around `emit`:
```python
from agentweir import Audit          # sdk/python/agentweir.py
Audit().emit("tool.call", decision="allow", reason="looked up the docs",
             data={"tool": "search", "hits": 3})
```
```js
const { Audit } = require('./sdk/node/agentweir');
new Audit().emit('tool.call', { decision: 'allow', data: { tool: 'search' } });
```
Inside `agentweir run`, the log, session, agent name and binary path are passed
to the command in `AGENTWEIR_LOG`, `AGENTWEIR_SESSION`, `AGENTWEIR_AGENT` and
`AGENTWEIR_BIN`, so no configuration is needed.

### See all of it at once
```
./examples/fictional-agent/run_demo.sh ./agentweir
```
A fictional agent reads a note, makes two MCP tool calls through the proxy (one
allowed, one blocked by `deny_tool = shell_exec`), fetches a local page through
the network proxy, writes a report, and reports its own steps through the SDK.
Three processes write one chain; the script ends by running `verify` over it.

## Kernel-enforced network confinement (Linux and macOS)

On Linux the mechanism is a network namespace. On macOS it is a seatbelt
profile applied by `/usr/bin/sandbox-exec`: outbound connections are allowed
only to the proxy's own port, and the command cannot change the profile. The
macOS path is **checked on macOS arm64 and Intel in CI**: a confined run there
shows a raw socket to 1.1.1.1 denied by the sandbox while a proxied request
still works, and the log records `net.confine` as enforced. Other macOS
versions are untested; `docs/macos-confinement.md` says exactly what it covers and what is
still open. `agentweir confine-profile` prints the profile on any OS.

Everything above relies on the program honouring proxy settings. `--confine`
removes that assumption for the network: the command runs in its own user and
network namespace, whose only interface is loopback, and a relay inside that
namespace hands each connection it accepts to the proxy outside. Policy,
logging and capture are unchanged, and the log says the kernel did it:
```
./agentweir run --confine --policy policy.example.conf --log audit.jsonl -- python3 agent.py
# {"type":"net.confine","layer":"net","confidence":"enforced","decision":"allow",
#  "host":"127.0.0.1","port":41234,...}
```
A command can be its own hostile witness and it still does not matter: any
`connect()` to anything except its own loopback relay fails in the kernel -
`ENETUNREACH` for the network, `ECONNREFUSED` for the host's loopback addresses,
whose counterpart inside the namespace is real but empty. That holds whether the
program uses raw sockets, a DNS library, a runtime that ignores `http_proxy`, or
hard-coded addresses.

What this does and does not cover, precisely:

- **Network reachability only.** Files, processes, signals and filesystem Unix
  sockets are shared with the host. A service reachable through a Unix socket
  (for example a container runtime socket) is still reachable.
- **It needs unprivileged user namespaces** (`/proc/sys/kernel/unprivileged_userns_clone`)
  or root. If the kernel refuses, `--confine` exits 2 and the command is never
  started. There is no silent fallback to the proxy-only mode.
- The command runs as uid 0 *inside* its namespace, mapped to your uid outside,
  so it sees itself as root. It can reconfigure its own namespace, but it
  cannot create a route out of it without privileges in the parent one.
- **The relay is a process, not a kernel feature.** A command with the same uid
  can kill it. That loses the network; it cannot regain it.
- HTTPS is still not inspected, and a program is still free to tunnel through
  an allowed host.
- The namespace code is the newest part of the tool: treat it as carefully
  tested (62 checks under both ASan/UBSan and ThreadSanitizer, including the
  text of the macOS profile) rather than audited. The macOS enforcement is checked
  on arm64 and Intel in CI.
- On macOS, files and processes are not confined and outbound Unix sockets are
  denied as well as network sockets, which is stricter than Linux in that one
  respect and weaker in the others. See `docs/macos-confinement.md`.

## What it does NOT do (read this)
- **By default it is not a sandbox.** Plain `run` works by setting proxy environment variables, so a program that ignores them, or uses raw sockets, bypasses it (Node's built-in fetch ignores proxy variables by default). `run --confine` closes that hole for the network on Linux, and on macOS with a seatbelt profile checked on arm64 and Intel in CI. On Linux 5.13+ it also applies a best-effort Landlock policy that allows writes only in the current directory, /tmp and /dev (reads and execution work everywhere); a kernel without Landlock leaves network confinement in place. Files and processes are otherwise not confined.
- HTTPS content is not inspected: it sees the host and port, not URLs, verbs or bodies.
- IPv6 literals, user-info URLs and non-HTTP protocols are rejected, not supported.
- The audit log detects edits, deletions, reordering and removed rotated files, but someone with full write access can rebuild the whole chain or cut off the end unless you hold a signed checkpoint somewhere they cannot write. See `docs/log-threat-model.md`.
- `deny_tool` is name filtering: a capability exposed under a second tool name is not covered.
- The emit API writes what the agent claims, labelled `best_effort`. It is not evidence.
- Not reviewed by an independent security expert.

## Tested so far
760 checks (750 in `make test` on Linux, plus the 10-check macOS seatbelt script),
and which detector each kind of test ran under is listed below rather than implied. 76 end-to-end proxy checks (blocking, bypass attempts, malformed
input, tampering, restart, monitor mode, run mode), 37 event-log checks
(rotation, sequence continuity across files, edit/delete/reorder/truncate,
checkpoints with and without a key, redaction, hostile input), 93 Phase 2 checks (MCP relay and `deny_tool`, malformed and oversized MCP messages, invalid UTF-8,
secrets in tool arguments, a sampling prompt recorded as a hash and a redacted
preview, a prompt template request, command and file capture, symlinks and hostile
filenames, emit validation, 20 concurrent emitters on one chain, both SDKs, and
the end-to-end demo), 62 Phase 3 checks (kernel confinement: direct
connections to the host's loopback and to the public internet failing in the
kernel, proxied traffic and policy still working from inside the namespace, 20
concurrent connections, monitor mode, exit codes, `--watch`, `emit`, and
consecutive runs on one chain; plus the macOS seatbelt profile text: it starts
at deny-by-default, has exactly two outbound rules and both name the proxy
port, changes only that port between runs, and is refused for a bad or
non-local proxy) and 130 evidence/export checks (the shipped
`verify.py` and `verify.js` run on their own against an extracted bundle: a good
bundle, tamper, truncation, no checkpoint, signed checkpoint with and without
the key, rotated segments, and agreement with each other and with `agentweir
verify` on the count and chain head; plus `export`
`--from`/`--to` scoping, inclusive bounds, full-timestamp bounds, an empty range,
and the bundle still carrying the whole log; plus `retain`: a dry-run that writes
nothing, a cutoff that prunes the oldest records, the retained head anchoring on
the pruned record, the pruned chain passing `verify` and the shipped `verify.py`,
an exact full-timestamp cutoff, a cutoff that keeps everything, one that leaves
nothing being refused, and a tampered source being refused) 49
policy-bundle checks (key generation and the RFC 8032 Ed25519 vectors, signing,
a bundle edited after signing failing and naming the field, an unsigned bundle
exiting 3 as unproven,
an embedded policy the parser would reject, and semantic diff/rollback), 42
licence checks (key generation, issuing a signed line for a licensee and an end
date, a licence edited after issue failing the signature, an expired licence
exiting 1 while the end date itself is still valid, a licence issued with another
key naming the wrong field, an unsigned licence exiting 3 as unproven, and the
canonical-form and usage refusals), 90
gate checks (exit codes for a matching log, an unexpected host, a denied tool, a
large write, a best-effort record, a tampered log and a missing log; the markdown
job summary; one real proxy session; and signed policy bundles: a signed bundle
passing and still catching a contradicting log, an unsigned bundle exiting 3 as
unproven, a bundle edited after signing naming `sha256`, the wrong `--pub`,
`--require-signed` refusing a plain file, and a tampered log still exiting 3),
68 timeline checks (the document
validated against the published schema, the golden document matched byte for
byte, two runs and a second locale and timezone agreeing byte for byte, both
edge kinds and their sort order, no edge across sessions, no step edge before a
tool call, `--session`, and exit 3 on an edited log with nothing on stdout), 35
fleet checks (three sources in one report, a bundle read and verified on its own,
a signed checkpoint checked with the key and reported unproven without it, a
tampered log, a truncated log against its checkpoint, a missing file, and a
retained log as a source), and
68 init-template checks (every `init` preset and template file parses as written
and again with every `# key = value` example line uncommented, no plural
`deny_methods` and no comma-separated `deny_*` list, the presets name themselves
and differ, and a generated default-deny file allows what it lists while denying
anything else). The
log chain is re-verified
independently in Python, not only by our own verifier.

| What ran in this environment | Detectors | Command |
|---|---|---|
| proxy, event log, MCP, capture, emit, SDKs, demo, bundles, policy bundles, licences, init templates, gate, timeline, fleet (750 checks on Linux; 760 with the 10-check macOS seatbelt script) | AddressSanitizer + UBSan | `make test` |
| confined network path (48 checks) | AddressSanitizer + UBSan | `make test` |
| confined network path (same 62 checks) | ThreadSanitizer | `make confine-tsan` |

All of the above was run on Linux x86_64 (a gVisor sandbox VM, kernel 4.19.0-gvisor).

Not run in this environment: the 300-concurrent-connection stress test
(`make stress`, 300 connections through the proxy under both AddressSanitizer
and ThreadSanitizer). It is defined by `make stress` and is run in CI on every
push on Linux; run it locally with `make stress`. The confined-path suites skip
themselves, with the kernel's own reason and exit code 0, on kernels that refuse
unprivileged user namespaces; a skip is printed, never turned into a pass. CI
runs `make test` on Linux and macOS and `make confine-tsan` on Linux on every
push, so a runner that blocks namespaces will show that skip there too. Windows (WSL) has not been tested. The macOS seatbelt path is exercised on `macos-latest` (arm64) and `macos-15-intel` by a CI step that runs `run --confine` and checks that a raw socket to 1.1.1.1 is denied and logged as enforced; its profile text is also checked on Linux. The full suite on macOS is informational: one macOS Intel run failed at `8d12a20`, and the job log is not readable without admin rights. It passed again at `e6d214f`. Only the seatbelt check is required on macOS. `docs/macos-confinement.md` lists what CI does not cover.

## Also included
`examples/delivery/deliver.sh LOG OUTDIR` builds the pack you send to a buyer: report, bundle, host table, timeline, supervisor scan, a README that prints the limits, and a blank invoice template. `examples/retention/` runs `retain` on a timer (cron, systemd, or CI), always dry-running first. `examples/questionnaire/` is a regulated workflow demo: an agent that fills a security questionnaire, three allowed calls that pass `gate`, and one `export_database` call that does not.

`tools/agent_scan.py` is a read-only scanner that flags risky settings in AI agent and MCP config files (hardcoded secrets, whole-disk access, unpinned packages). It is a single standard-library Python file: `python3 tools/agent_scan.py`.

### AgentTrace (replay, evals, regression, CI)
`agenttrace/` is a standard-library Python module over an agentweir audit log:
```
python3 -m agenttrace audit.jsonl --binary ./agentweir            # verify chain + run evals
python3 -m agenttrace audit.jsonl --binary ./agentweir --baseline base.jsonl  # + regression diff
python3 -m agenttrace audit.jsonl --binary ./agentweir --json     # machine-readable report
```
It reuses `agentweir verify` for chain integrity, then runs pass/fail assertions
(no blocked network, no denied tools, no file deletes, no large files, no
best-effort records, no errors) and emits a GitHub Actions step summary when
`GITHUB_STEP_SUMMARY` is set. Exit code is 0 only when everything passes.

### Red-team lab
`examples/redteam/run.py` runs a small set of adversarial scenarios against a
binary and reports pass/fail:
```
python3 examples/redteam/run.py ./agentweir
```
These are behaviour checks, not a security certification. See `examples/redteam/README.md`.

## License

Functional Source License 1.1, MIT future license (FSL-1.1-MIT). See `LICENSE`.

- Free to read, run, modify and self-host **for internal use by anyone, including companies of any size, with no seat limit**.
- Not free for a commercial product or service that substitutes for this one; that needs a commercial licence.
- Every release converts to plain MIT two years after it is published.

The paid tier sells features and support (signed policy bundles, retention and
export, a CI gate, a support address), never permission to run the binary. See
[`docs/PAID_TIER.md`](docs/PAID_TIER.md).

The business model and the numbers behind it are in [`docs/BUSINESS.md`](docs/BUSINESS.md).
