# Security questionnaire: pre-written answers

For a buyer's vendor review. Copy the answers as they are. Each one is either a
fact in this repository or an explicit "no". Do not upgrade a "no" into a "yes"
in a meeting; a reviewer who finds one wrong answer stops trusting the rest.

Last checked: 2026-12-12, against v0.4.0.

## Company

| Question | Answer |
|---|---|
| Legal entity name | None yet. The project is maintained by an individual in Nepal. There is no incorporated company, so there is no registration number, VAT number or DPA signatory today. |
| Where are you based? | Nepal. |
| How many employees? | One maintainer. |
| How long have you operated? | The public repository and releases date from 2026. |
| Do you have insurance (cyber, E&O)? | No. |
| Can you sign our MSA and DPA? | Not today. A guardian-registered firm is in progress. Until then, work is limited to a paid pilot under a short written agreement, paid by invoice. |
| Who else can access our data? | Nobody. There is no hosted service, no account and no telemetry, so no third party receives anything. |
| What happens if you disappear? | The source is public and the licence converts to plain MIT two years after each release, so the code cannot be locked away. The binary keeps working with no server and no licence check. |

## Data handling

| Question | Answer |
|---|---|
| What data do you collect? | None. The tool writes a log file on the customer's own machine to a path the customer names. |
| Is there telemetry or analytics? | No. The binary makes no outbound connection of its own. |
| Where is data stored? | On the customer's machine, at the path given with `--log`. |
| Do you have access to it? | Only if the customer sends a log or bundle to us. That is their choice, per file. |
| Is data encrypted at rest? | Not by the tool. The file is plain JSONL with a hash chain; disk encryption is the host's job. |
| Is data encrypted in transit? | The tool does not transmit data. When it proxies a connection, it passes bytes through unchanged. |
| What is logged? | Host, port, method, byte counts for network events; tool name, argument hash and a redacted preview for MCP calls; path, size and SHA-256 for file events; process start and exit. File contents are never read. |
| Are secrets redacted? | Yes, before writing: GitHub, OpenAI, AWS, Slack, Google and GitLab tokens, JWTs, bearer tokens, `name=value` secrets, PEM blocks become `[REDACTED:<hash>]`. It is pattern matching, not a guarantee. `agentweir redact` shows the filter. |
| How long is data kept? | The customer decides. `--rotate-bytes` and `--keep` bound log growth; `retain` prunes old records; `export --from/--to` produces a dated bundle. |
| Can we delete data? | Yes, delete the log file. There is no copy elsewhere. `retain` prunes older records into a new file whose chain still verifies. |
| Do you process personal data (GDPR)? | The tool does not transmit or receive personal data. A log may contain hostnames and file paths, which the customer controls. We are not a processor of customer data because we never receive it. |
| Data residency | Wherever the customer's machine is. |

## Architecture and access

| Question | Answer |
|---|---|
| What is the deployment model? | Local binary on the developer or CI machine. Optional self-hosted Docker image. No SaaS. |
| Does it need root or admin? | No. It runs as the invoking user. Kernel confinement needs unprivileged user namespaces (Linux) or `sandbox-exec` (macOS). |
| Does it open a network port? | Only when the customer runs `proxy` explicitly. The documented examples bind localhost. |
| Does it run a background service? | No. There is no daemon, no scheduled task and no auto-update. |
| What are the default credentials? | None. There are no accounts, passwords or API keys. |
| How is access controlled? | By the operating system's file permissions and by the fact that only a process the customer starts is observed. |
| Can an agent bypass the policy? | With plain `run`, yes: it sets proxy environment variables, so a program that ignores them or uses raw sockets bypasses the proxy. `run --confine` closes that for network reachability on Linux and macOS. Files and processes are otherwise not confined. HTTPS content is not inspected, so a tunnel through an allowed host is possible. |
| What is the blast radius of a bug in the tool? | It is a local process running as the user, so a memory bug is bounded by that user's privileges. It is written in C++17 with no third-party runtime code, and CI runs the suite under AddressSanitizer, UBSan and ThreadSanitizer. |
| Does it modify the system? | It writes the log file you name, and nothing else. It does not install a service, change firewall rules or edit system configuration. |

## Cryptography

| Question | Answer |
|---|---|
| What primitives are used? | SHA-256 for the record chain and digests; Ed25519 for checkpoints, policy bundles and licence lines. |
| Are they from a library? | Ed25519 and SHA-256 are implemented in-tree, checked against RFC 8032 and FIPS 180-4 test vectors in the test suite. There is no OpenSSL or libsodium dependency. |
| Where are keys stored? | A file the customer creates (`policy keygen`, or `head -c 32 /dev/urandom`), mode 0600. Keys never leave the machine. |
| Can you decrypt our data? | No. There is nothing to decrypt and no key escrow. |
| Is there a key rotation story? | Generate a new key, sign new checkpoints and bundles, distribute the new public key. Old signatures stay verifiable with the old public key. |

## Log integrity

| Question | Answer |
|---|---|
| How is the log protected? | Each record carries the hash of the previous one. `verify` walks the chain across rotated files. A signed checkpoint records "N records, ending at hash H" so truncation becomes visible. |
| Can someone with write access edit it? | They can rebuild the whole chain if they have full write access and no checkpoint is held elsewhere. The tool states this plainly; the mitigation is a checkpoint kept somewhere the agent cannot write. |
| How does a third party check it? | `agentweir evidence LOG --bundle out.zip` includes `verify.py` and `verify.js`. Either one runs alone, offline, with no install. Exit 0 valid, 1 failed, 3 unproven (no checkpoint). |
| Is the format documented? | Yes: schema v2 in `README.md`, `docs/timeline.schema.json`, and `docs/log-threat-model.md` for what it can and cannot detect. |

## Testing and assurance

| Question | Answer |
|---|---|
| How is it tested? | 760 checks in `make test` on Linux (750 plus the 10-check macOS seatbelt script), under AddressSanitizer and UBSan; 62 confinement checks under ThreadSanitizer. CI also runs a 300-connection stress test and a reproducible build. |
| Is there a security review or pen test? | No. Not reviewed, not audited, not certified. |
| Do you have SOC 2 / ISO 27001? | No, and no plan to claim one before it exists. `docs/COMPLIANCE_MAPPING.md` maps claims to NIST AI RMF and OWASP LLM items and marks the gaps. |
| How do you handle vulnerabilities? | Report privately to fymunotbready@gmail.com (see `SECURITY.md`). Fixes ship in the next release. No bounty, no SLA today. |
| Do you scan dependencies? | There are no runtime dependencies. CI runs a config scanner (`tools/agent_scan.py`) and a secret-pattern test on the log filter. |

## Support and continuity

| Question | Answer |
|---|---|
| Support hours? | Email, best effort, 2 business days on a paid Team plan. Community support through GitHub issues. |
| Is there an SLA? | Not today. An Enterprise contract can name a response target. |
| Uptime commitment? | Not applicable: there is no hosted service. |
| Roadmap? | `STATUS.md` and `CHANGELOG.md`. Priorities are set by pilot customers. |
| Exit / data export? | Copy the log files and run `evidence --bundle`. Nothing is held by us, so there is nothing to return or delete. |

## Answers to keep short

- "Are you compliant with X?" → "We map our claims to that framework and mark the gaps; we have no attestation."
- "Can you guarantee it blocks everything?" → "No. It denies every destination not in the policy, and it says what it cannot see."
- "Do you have a SOC 2 report?" → "No. If that is a hard requirement, this is not the right vendor yet."
