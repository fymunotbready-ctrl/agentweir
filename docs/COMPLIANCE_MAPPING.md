# Claims mapped to NIST AI RMF and the OWASP LLM Top 10

Each claim AgentWeir makes, next to the framework item it can serve, with how
strong the evidence is. Written for a buyer's reviewer, so the gaps are as easy to
read as the coverage.

**This is not a certification, an attestation, or an independent audit.** No
accredited body has reviewed this software. The marks describe what our own test
suite exercises; they do not show that a deployment meets any standard. NIST says
its actions "do not constitute a checklist", and this page follows that. It claims
no conformity.

Mapped 2026-12-09 against NIST AI RMF 1.0 (January 2023) and the OWASP Top 10 for
LLM Applications 2025. Framework IDs change; check the current text before relying
on a row.

| Mark | Meaning |
|---|---|
| **Evidenced** | A named test fails if the behaviour stops. It runs in `make test`. |
| **Partial** | Part is tested; the rest is out of scope, untested, or depends on deployment. |
| **Not covered** | We do nothing here. The buyer needs another control. |

"Evidenced" always means *tested by us*, never *reviewed by someone else*.

## Our claims

| Claim | NIST AI RMF | OWASP | Mark | Suite |
|---|---|---|---|---|
| Everything not in the policy is denied, and a block prints a reason | GOVERN 1.2 | LLM06 | Evidenced | `test_agentweir.py` (76) |
| On Linux, `run --confine` makes the network limit kernel-enforced, so ignoring proxy settings does not help | MANAGE 1.3 | LLM05, LLM06 | Evidenced | `test_phase3.py` (62, also TSan) |
| On macOS, `run --confine` applies a seatbelt profile that allows outbound only to the proxy port, with no unconfined fallback | MANAGE 1.3 | LLM05, LLM06 | **Evidenced on macOS arm64 and Intel** | `tests/test_macos_confine.py` in CI on `macos-latest` and `macos-15-intel`: a raw socket to 1.1.1.1 is denied by the sandbox, a proxied request still works, one `net.confine` record with `confidence: enforced` before `proc.exec`, no proxy contact from the direct attempt, chain verifies. Profile text also checked on Linux (`test_phase3.py`, 14). Other macOS versions not run. |
| The log is a hash chain: an edit, deletion, reordering or removed segment is detected | GOVERN 1.5 | — | Evidenced | `test_log.py` (37) |
| A signed checkpoint makes truncation of the newest records visible | GOVERN 1.5 | — | Evidenced | `test_log.py` (37) |
| A third party checks a bundle offline with `verify.py` or `verify.js`, without AgentWeir | MEASURE 3.1 | — | Evidenced | `test_evidence.py` (130) |
| Credential-shaped values are redacted before they are written | GOVERN 1.2 | LLM02, LLM07 | Evidenced | `test_log.py` (37) |
| The MCP relay records tool calls and blocks a tool named in `deny_tool` | GOVERN 1.2 | LLM06 | Evidenced | `test_phase2.py` (93) |
| An MCP sampling prompt is recorded as a SHA-256 plus a redacted preview before it reaches the model | MEASURE 3.1 | LLM01, LLM07 | Evidenced | `test_phase2.py` (93) |
| CI fails when the log contradicts the policy, and makes no judgement when the log fails verification | GOVERN 1.5 | LLM06 | Evidenced | `test_gate.py` (90) |
| One signed policy reaches many machines; an unsigned bundle is reported as unproven | GOVERN 1.2 | LLM06 | Evidenced | `test_policy_bundle.py` (49) |
| A log can be trimmed to a retention window and the trimmed chain still verifies | MANAGE 4.1 | — | Evidenced | `test_evidence.py` (130) |
| A log becomes one ordered timeline per session, with inferred edges labelled | MEASURE 3.1 | — | Evidenced | `test_timeline.py` (68) |
| The tool makes no outbound connections and sends no telemetry | GOVERN 6.1 | — | **Partial** | Source review only; no test yet with no route out |
| `tools/agent_scan.py` flags unpinned packages and hardcoded secrets in agent and MCP configs | GOVERN 6.1 | LLM03 | **Partial** | Configs only; no SBOM, no signature check |

## NIST AI RMF

| Item | What we offer | Mark |
|---|---|---|
| GOVERN 1.1 legal and regulatory duties | Nothing. That is the buyer's legal work. | **Not covered** |
| GOVERN 1.2 trustworthiness in policy | A policy file, a signed bundle and a default-deny decision. Not a risk assessment. | **Partial** |
| GOVERN 1.5 ongoing monitoring | A CI gate, retention, and a log a reviewer can walk. No dashboard, no alert routing. | **Partial** |
| GOVERN 6.1 third-party AI risk | The scanner flags risky config. No vendor assessment, no inventory, no SBOM. | **Not covered** |
| MAP 1.1 intended purpose | Nothing. We record what ran, not what it was meant to do. | **Not covered** |
| MAP 2.3 / 4.1 capabilities and components | `report` and `timeline` show hosts and tools actually used. Observed use, not a declared design. | **Partial** |
| MEASURE 2.1 tests, metrics and tools | 760 checks under ASan/UBSan (750 on Linux, plus the 10-check macOS script); the confined path also under TSan. This measures our software. | **Partial** |
| MEASURE 2.7 security and resilience evaluated | Proxy, confine, tamper and red-team suites. No independent review, no penetration test. | **Partial** |
| MEASURE 2.11 fairness and bias | Nothing. | **Not covered** |
| MEASURE 3.1 risk tracked over time | A time-ordered record of decisions, kept for a set period. Not a risk register. | **Partial** |
| MANAGE 1.3 risk response | Deny at the network and tool boundary, before the action. | **Partial** |
| MANAGE 2.3 deactivation | Named tools and hosts can be denied. There is no kill switch for a running agent. | **Not covered** |
| MANAGE 4.1 post-deployment monitoring | Log, checkpoint, gate and retain cover what ran under the tool. Not the rest of the estate. | **Partial** |
| MANAGE 4.2 incident response | Nothing. No alert to a person, no runbook. | **Not covered** |

## OWASP Top 10 for LLM Applications 2025

| ID | What we do | Mark |
|---|---|---|
| LLM01 Prompt Injection | Nothing detects injected text. The allowlist, `deny_tool` and `--confine` limit what an injection can reach. Not tested against an injection corpus. | **Partial** |
| LLM02 Sensitive Information Disclosure | Secrets redacted before write; egress default-deny. HTTPS bodies are not inspected; file contents are stored as size and hash only. | **Partial** |
| LLM03 Supply Chain | Configs scanned for unpinned packages and hardcoded keys. No SBOM or signature check. | **Partial** |
| LLM04 Data and Model Poisoning | Nothing. We do not touch training data or weights. | **Not covered** |
| LLM05 Improper Output Handling | `--confine` and tool policy limit what a bad output can reach. Output is never parsed or cleaned. | **Partial** |
| LLM06 Excessive Agency | Default-deny hosts, named tool denial, and an approval step for named tools. No per-user permission, spend limit or data-scope rule. | **Partial** |
| LLM07 System Prompt Leakage | A sampling prompt is recorded redacted and hashed, so a later audit can see what the model was asked. Prompt and response are not inspected or blocked. | **Partial** |
| LLM08 Vector and Embedding Weaknesses | Nothing. No vector store, no retrieval path. | **Not covered** |
| LLM09 Misinformation | Nothing checks whether output is true. Self-reported records are labelled `best_effort` and `gate` treats them as a finding, so an audit tells a claim from an observation. | **Not covered** |
| LLM10 Unbounded Consumption | The allowlist limits reachable hosts. No token, rate or cost cap. | **Partial** |

## What the buyer must add

A risk assessment and named approvers. Identity per agent and per user, with data
scope. Content inspection inside TLS. Alert routing, an incident runbook and
someone on call. An SBOM and a dependency review. An independent review of this
tool, if the deployment depends on it.

## Re-checking this page

Run `make test`; each Evidenced row names its suite. Change this page in the same
commit that changes the behaviour, or the row becomes false.
