# agentweir

![ci](https://github.com/fymunotbready-ctrl/agentweir/actions/workflows/ci.yml/badge.svg)

> **Status: early prototype (v0.2). Not security-reviewed. Do not rely on it to protect anything valuable yet.** Bug reports and honest feedback are very welcome: open an issue.

Records which servers a program connects to, helps you turn that record into an allowlist, and blocks everything else. Built for AI agents and coding assistants; works with any program that respects proxy settings.

## Install

### One command

Linux (x86_64 or arm64) and macOS (Apple silicon). The script downloads the release for your machine, verifies it against the published SHA-256 checksums, and only installs it if the checksum matches:
```
curl -fsSL https://raw.githubusercontent.com/fymunotbready-ctrl/agentweir/main/install.sh | sh
```
Pin a release with `AGENTWEIR_VERSION=v0.2.2`; install without sudo with `PREFIX=$HOME/.local`. It needs `curl`, `tar` and `sha256sum` or `shasum`. Intel Macs have no published binary yet: build from source. Read `install.sh` before piping it into a shell, as with any installer.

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
This installs the compiler, `make` and `curl`. (macOS support is expected to work but has not been tested yet. If the build fails, please open an issue with the error.)

**Windows**
agentweir uses Unix networking and does not build natively on Windows. Use WSL2 (Windows 10/11): open PowerShell as administrator, run `wsl --install`, restart, open the Ubuntu app, then follow the Linux steps above inside it. (Not tested on WSL yet; please report problems.)

**Then, on all three:**
```
git clone https://github.com/fymunotbready-ctrl/agentweir
cd agentweir
make
./agentweir selftest        # should print 4 PASS lines
```

## Try it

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
```
docker build -t agentweir .
docker run --rm agentweir version
```
By default the image runs as a proxy. Publish the port on localhost only: `docker run --rm -p 127.0.0.1:8899:8899 agentweir`. The image is built from this source, runs as a non-root user, and is untested on the maintainer's side so far: please report problems.

**Container enforcement (stronger than the environment-variable mode).** `examples/docker-compose.yml` puts your agent on a network with no route to the internet; its only way out is through agentweir, so it cannot bypass the proxy by ignoring proxy settings:
```
cd examples
docker compose up --build --abort-on-container-exit
docker compose logs proxy      # look for BLOCKED
```

### GitHub Action: scan agent and MCP configs on every pull request
```yaml
- uses: actions/checkout@v4
- uses: fymunotbready-ctrl/agentweir/actions/agent-scan@v0.2.2   # pin a release tag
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
| `run --policy FILE [--log FILE] -- CMD...` | Runs CMD with its web traffic going through agentweir |
| `report LOGFILE` | Hosts contacted: allowed, blocked, would-block |
| `suggest LOGFILE` | Drafts a policy from what was observed |
| `check --policy FILE HOST:PORT` | Explains whether a destination would be allowed (no network used) |
| `verify LOGFILE [--key FILE]` | Checks the hash chain across rotated files, and the checkpoint if there is one |
| `checkpoint LOGFILE [--key FILE]` | Signs the chain as it stands now, so later truncation is detectable |
| `redact [--check]` | Shows what the log's secret filter does to text on stdin |
| `proxy --policy FILE` | Runs just the proxy, so you can point tools at it yourself |

Policy files are a few `key = value` lines (see `policy.example.conf`). Everything not listed is denied. Blocked connections print a visible `agentweir: BLOCKED host:port - reason` line, because many tools only show a confusing error.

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

## What it does NOT do (read this)
- **It is not a sandbox.** It works by setting proxy environment variables. A program that ignores them, or uses raw sockets, bypasses it. Some tools (for example Node's built-in fetch) ignore proxy variables by default. A kernel-enforced mode is the next milestone.
- HTTPS content is not inspected: it sees the host and port, not URLs, verbs or bodies.
- IPv6 literals, user-info URLs and non-HTTP protocols are rejected, not supported.
- The audit log detects edits, deletions, reordering and removed rotated files, but someone with full write access can rebuild the whole chain or cut off the end unless you hold a signed checkpoint somewhere they cannot write. See `docs/log-threat-model.md`.
- Not reviewed by an independent security expert.

## Tested so far
97 checks under AddressSanitizer and UBSan: 60 end-to-end proxy checks (blocking, bypass attempts, malformed input, tampering, restart, monitor mode, run mode) and 37 event-log checks (rotation, sequence continuity across files, edit/delete/reorder/truncate, checkpoints with and without a key, redaction, hostile input). The log chain is re-verified independently in Python, not only by our own verifier. Plus a 300-connection stress test under AddressSanitizer and ThreadSanitizer, on Linux x86_64. Run them yourself with `make test` and `make stress` (needs `python3`). CI builds and runs the suite on Linux and macOS on every push; see the badge above. Windows (WSL) and Intel Macs have not been tested.

## Also included
`tools/agent_scan.py` is a read-only scanner that flags risky settings in AI agent and MCP config files (hardcoded secrets, whole-disk access, unpinned packages). It is a single standard-library Python file: `python3 tools/agent_scan.py`.

## License
MIT. See `LICENSE`.
