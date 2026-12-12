# Go to market: the exact steps from here to a paying customer

This is the operational plan. The strategy and the exit math are in
`docs/BUSINESS.md`; the price list is in `docs/PAID_TIER.md` and on the
pricing page. This file is the "what do I do on Monday" part.

The rule for everything below: **one paid invoice beats any amount of code.**
Do not build another feature until a stranger has paid for something.

## 1. What is done, what is left

| Piece | State | Who |
|---|---|---|
| Working binary, 4 platforms, verifiable log | done | – |
| Release v0.4.0 and install one-liner | done | – |
| Landing page | done | – |
| **Pricing page** (`pricing.html`) | done 2026-12-12 | – |
| **Trust page for reviewers** (`trust.html`) | done 2026-12-12 | – |
| **Security questionnaire answers** (`docs/SECURITY_QUESTIONNAIRE.md`) | done 2026-12-12 | – |
| **One-page buyer summary** (`docs/ONE_PAGER.md`) | done 2026-12-12 | – |
| **Pilot agreement template** (`docs/PILOT_AGREEMENT.md`) | done 2026-12-12 | lawyer/guardian reads it |
| **Docker image published to GHCR** (`.github/workflows/image.yml`) | written, first run must be checked | – |
| Demo recording, 60–90 s | **missing** | you, or a friend |
| Homebrew tap | **missing** | you (`HOMEBREW_TAP_TOKEN`) |
| 100 named prospects | **missing** | you |
| 1 paid invoice | **missing** | you |
| Registered firm + guardian signatory + bank account | **missing** | guardian |
| Independent security review | **missing** | paid, later |
| SOC 2 / ISO | **not started, do not claim** | later, if ever |

Nothing in the "missing" list is code. That is the point: the product is far
enough along. The gap is distribution and paperwork.

## 2. Pick one buyer and say no to the rest

**Ideal first customer:** a team of 5–50 developers that already runs a coding
agent (Claude Code, Cursor, Codex, Copilot, an MCP client) in CI or on developer
laptops, and has someone who must answer "what did it do" — a platform lead, an
engineering manager, or a security engineer.

**Triggers that make them buy now:**

- They had an incident, or read about one, and cannot reconstruct what happened.
- A customer or auditor sent them a security questionnaire about AI tools.
- They are about to give an agent write access to a repository or cloud account.
- They already ship to a regulated customer and need evidence per release.

**Who to ignore for now:** banks, hospitals, government, anyone who needs SOC 2
to start a conversation, and anyone who wants a dashboard across SaaS. You will
lose those, correctly, and the loss will cost you a month.

## 3. Build a list of 100 names (2 evenings, no tools to buy)

Use GitHub search in a browser. These queries find people who already run agents:

- `path:.mcp.json` — repositories with an MCP config.
- `"claude_code" in:file filename:.claude` — Claude Code settings.
- `path:.cursor/mcp.json`
- `"mcpServers" in:file` — MCP client configs anywhere.
- `topic:ai-agent pushed:>2026-09-01 stars:5..200`
- `path:.github/workflows` `"anthropic" OR "openai"` — teams with an agent in CI.

For each hit, record: repository, company or person, what agent they use, a
public contact (commit email, profile, site), and one sentence on why they need
evidence. A plain text file is enough. One hundred rows is the target; fifty is
enough to start.

Second source: the people who commented on agent-incident threads on Hacker News,
r/mcp, r/LocalLLaMA, r/netsec. They have already said the problem out loud.

Third source: local. FOSS Nepal, Kathmandu developer meetups, security meetups.
Ten people in a room is worth more than a thousand page views.

## 4. The offer (keep it this small)

Two things only. Do not sell a platform.

1. **Agent evidence pack, $300–600 one-off.** One week of wrapped sessions, the
   verified bundle, an HTML report, a one-page summary for their manager.
2. **Two-week pilot, fixed price.** One repository, policy plus CI gate, written
   findings, refund if they are not satisfied.

The Team plan ($4,900/yr) is what a pilot turns into. Do not open with it.

## 5. The first email (under 120 words)

Subject: `what your coding agent connected to last week`

> Hi <name>,
>
> I saw <repo / post> uses <agent>. Quick question: if someone asked what it
> connected to last week, could you show them a record?
>
> I built a small tool for that. One binary, no account, no telemetry. It blocks
> hosts that are not on an allowlist and writes a hash-chained log that anyone
> can verify offline — no install needed on their side.
>
> I can send the exact commands for your setup, or run a one-week evidence pack
> for $400 and send you the report. Either way you keep it.
>
> Worth 15 minutes? Happy to do it by email if a call is awkward.
>
> — <your name>, AgentWeir

Rules: plain text, no attachment, no tracking pixel, no "revolutionary". One
follow-up after 4 days, then stop. Twenty a day, five days a week. Expect one or
two replies per hundred. That is normal, not failure.

Second email, if they replied once but went quiet:

> Following up once and then I will stop. If the timing is wrong, tell me when to
> come back. If the problem is not real for you, that is useful too — I would
> rather know.

## 6. The 20-minute call

Do not demo first. Ask, in this order, and write the answers down:

1. Which agent, and where does it run — laptop, CI, or both?
2. What can it reach? Repos, cloud, package registries, internal services?
3. Has anything gone wrong, or almost gone wrong?
4. Who asks you for proof, and what do they ask for?
5. What would you have to show them today? (Listen for "nothing" or "a Slack
   thread".)
6. If this worked, who else has to say yes, and what do they need?
7. What would make this a waste of your time?

Then, only if they asked: share the screen and run the 60-second demo from
`docs/DEMO_SCRIPT.md`. End with one question: "Shall I send the two-week pilot
scope, or is the one-week report enough?"

Record the answers in a file. After ten calls, the pattern in those answers sets
the price and the next feature. That is the only market research that counts.

## 7. Deliver the pilot

Week 1: install, wrap one agent, collect a host list, write the policy, review it
with them line by line, put the gate in CI.

Week 2: run it, produce `fleet` output for their machines, build the bundle with
`examples/delivery/deliver.sh`, write one page of findings that includes what the
tool did **not** see.

Deliver even if they do not pay yet. Then ask the question that is worth more
than the fee: "What would have made this worth $5,000?"

## 8. Get paid (no card, no Stripe)

1. Fill `docs/PILOT_AGREEMENT.md`, convert to PDF, send with
   `examples/delivery/invoice-template.md` filled in.
2. Payment by international bank wire to a guardian-held or registered-business
   account. Include the SWIFT details and the exact amount in USD.
3. Keep a one-line refund promise: not satisfied in 14 days, full refund.
4. Do not take money into a personal account of a minor, do not use crypto, do
   not build a checkout.

If the buyer's finance team cannot pay an individual in Nepal, ask whether they
can pay a contractor platform their company already uses. If not, that deal is
not available yet; write it down and move on.

## 9. Answers to the five objections you will hear

| They say | You say |
|---|---|
| "Do you have SOC 2?" | "No. No certification and no independent review. If that is a hard requirement, this is not the right vendor yet. What I do have is a log your own team can verify without trusting me." |
| "Who is behind this? Are you a company?" | "One maintainer in Nepal, no company yet. The licence converts to MIT two years after each release, so the code cannot be taken away from you." |
| "We already use Zenity / Clutch / Reco." | "Those inventory agents across the company through connectors. This records and limits what runs under it, locally, in fifteen minutes. Different question, and they can run together." |
| "It is free, so why pay?" | "The binary is free and always will be. You are paying for one shared policy, retention, the fleet view, the CI gate and an email address that answers." |
| "Can you block everything?" | "No. It denies every destination not in the policy, and it says what it cannot see — HTTPS bodies, files outside the watched directory, an agent's own claims." |

## 10. Weekly scoreboard (five numbers, one line each)

- Emails sent.
- Replies.
- Calls held.
- Pilots started.
- Invoices paid.

Post it in `PROGRESS.md` every Sunday. If emails sent is zero for a week, nothing
else on this page matters.

## 11. Gates: do not skip ahead

- **After 1 paid invoice:** register the firm (guardian as signatory), open the
  business bank account, publish the real price list.
- **After 3 paid pilots:** turn on the Team tier, start the Homebrew tap, record
  the demo properly.
- **After 10 paying teams:** pay for an independent review, then write the
  security page with the report attached.
- **Before any of that:** do not build SSO, a hosted dashboard, a billing system
  or connectors.

## 12. The 30-day checklist

- [ ] Publish the pricing and trust pages (done; confirm on the live site).
- [ ] Check the Docker image workflow ran and `docker pull` works.
- [x] Record 90 seconds following `docs/DEMO_RECORD_CHECKLIST.md`:
  <https://youtu.be/phzror3cAQA>, on the page. Three still frames show the six
  commands and the blocked requests. The owner watched the last 10 seconds on
  12 December 2026 and confirmed it ends on `OK: chain valid`.
- [ ] Set the YouTube title to `AgentWeir demo: block a request, verify the log`
  and upload `thumbnail-1280x720.png` as the custom thumbnail. The owner does
  this in the YouTube Studio app (Step 6 of the checklist). Until then the
  listing shows the old title and the old "FIREWALL FOR AI AGENTS" image.
- [ ] Write 100 prospect rows.
- [ ] Send 20 emails a day for 10 working days.
- [ ] Hold 5 calls; write the answers down.
- [ ] Send 3 pilot scopes.
- [ ] Post Show HN once, on a Tuesday–Thursday morning US time.
- [ ] Publish one findings post: "What 10 popular MCP servers ask for".
- [ ] Get one invoice paid, or one written "no" that says why.

One paid invoice in 30 days is a good month. Zero is information, not a verdict:
it usually means the list was wrong, not the product.
