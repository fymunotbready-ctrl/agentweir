# Paid tier: what is free, what is sold

Read the licence first, because it changes what can be sold: `LICENSE` is
FSL-1.1-MIT, which already grants **free internal use, of any size, to any
organisation**. A 5,000-person bank may run this on every laptop for nothing.

So the paid tier is **not** permission to run the binary. Selling that would
contradict the licence, and a buyer who reads `LICENSE` would notice. What is
sold is the set of things that only have value once there are many machines,
many people, and someone accountable for the record.

## Free forever (no account, no seat count, no expiry)

- The binary and every command in it: `run`, `--confine`, `mcp-proxy`, `emit`,
  `report`, `suggest`, `hall`, `check`, `verify`, `checkpoint`, `redact`,
  `evidence`, `proxy`, `wrap`.
- Local evidence reports (HTML, printable to PDF).
- Local signed checkpoints and independent verification.
- All of it on unlimited machines, for unlimited internal users, at any company.

## Sold

| Capability | Free forever | Team | Enterprise |
|---|---|---|---|
| Binary, local commands, local reports | yes | yes | yes |
| Machines / internal users | unlimited | unlimited | unlimited |
| **Signed policy bundles** (`policy sign`, `policy verify`, `policy diff`) — one policy, every laptop, no server | – | yes | yes |
| **Offline licence lines** (`licence keygen`, `licence issue`, `licence verify`) — a signed line with a licensee and an end date, checked on the buyer's machine with no server and no account | – | yes | yes |
| **Scheduled retention + export** (evidence kept for a contract period, exported on a schedule) | manual | yes | yes |
| **Fleet report** (`fleet` over many bundles: which machine verified, which did not) | – | yes | yes |
| **Shared approval inbox** — every human decision on one record, not per laptop | – | yes | yes |
| **CI gate** (`gate LOG --policy P`, built 2026-12-08) — build fails when the log shows a host outside the approved set | – | yes | yes |
| **SSO / OIDC** and per-team policy scoping | – | – | yes |
| **Hosted retention** (optional, self-hosted first) | – | optional | optional |
| Support | community | email, 2 business days | named contact, response target in contract |
| Starting price hypothesis (test, do not quote as final) | $0 | $4,900/yr up to 25 devs | from $25,000/yr |

Every row in the paid column is a feature or a service obligation. None of them is
"a licence to use the software".

The licence line is the same: it is a receipt for a support contract and the team
features above, not a key that unlocks the binary. `licence verify` says who
issued it, that nobody edited it, and whether the end date has passed. It cannot
stop anyone from building the source, and it is not meant to: the FSL already
grants free internal use.

## The one thing the licence does restrict

FSL forbids a **Competing Use**: making this available to others in a commercial
product or service that substitutes for it — for example reselling it, or hosting
it as a paid alternative to it. A company that wants to embed it in their own
commercial product needs a separate commercial licence. That restriction comes
from the licence, not from this pricing page, and it is the reason the licence
change was made.

## Why this split makes commercial sense

1. **It survives being read.** Anyone can check the licence and confirm they are
   allowed to run this at work for free. That removes the single biggest
   objection in an evaluation and it is also true.
2. **It sells to the person with the problem.** A single developer has no budget
   and no reason to pay. The team lead who has to answer "what did the agent do
   across all 40 laptops last quarter, in a form I can hand to an auditor" does.
   That person buys retention, export, one shared policy and a support address.
3. **The free tier is the distribution.** No account, no telemetry, no trial
   timer. The argument the product already makes is also the sales motion.

## What must exist before charging anyone

1. **Built** (2026-12-08): `policy keygen` / `policy sign` / `policy verify` /
   `policy diff` with Ed25519 keys, verified offline. Without this the Team tier
   had nothing in it.
2. A retention/export pack that produces an immutable bundle for a date range, on a schedule. **Built 2026-12-08/09**: `agentweir export` (alias of `evidence`) accepts `--from DATE --to DATE` and scopes the report to that range while the bundle still carries the full verified log; `agentweir retain LOG --before DATE [--out FILE] [--dry-run]` prunes records older than the cutoff and proves the trimmed log still verifies. A dry-run prints the kept and pruned sequence spans and writes nothing. The scheduler is `examples/retention/` (cron, systemd timer, CI job, all calling one script that dry-runs first), and `examples/delivery/` turns a log into the pack a buyer receives, with a blank invoice template.
   - `agentweir fleet SOURCE... [--key FILE]` (built 2026-12-09) reads many logs and bundles and prints one row per machine: records, sequence span, chain head, checkpoint state, and a verdict. It never merges chains, and a signed checkpoint it cannot check is `UNPROVEN` (exit 3), not a pass. This is the "what happened across 40 laptops" answer; a machine that sent nothing has no row, and the report says so.
3. An invoice (PDF) and a **bank wire** path. Card checkout is unavailable from
   Nepal, so do not design the funnel around Stripe.
4. A one-line refund promise.

## Order of operations (do not reorder)

1. Deliver one paid **evidence pack** as a service, $300–600, invoiced, paid by
   wire. This needs none of the software above.
2. Do it three times for three different teams.
3. Build `policy sign/verify/diff` (the first real Team feature).
4. Then the CI gate, then retention/export, then support hours.
5. Only after 20 paying teams: SSO and hosted retention.

See `docs/BUSINESS.md` for the exit math and the legal gates, and
`docs/ZENITY_AND_GAPS.md` for what "better than the incumbents" has to mean in
practice.
