# The commercial path: how a $500M exit actually happens

This file replaces the "free and open source, hope it spreads" plan. It is written
against real numbers, dated, with sources at the bottom. It also says plainly which
gates are closed to a 17-year-old in Nepal with no company, no card rails and $0 —
because those gates, not the product, decide whether this becomes a business.

## 1. What the comparables actually did

| Company | What it sells | Capital raised | ARR at exit talk | Reported exit |
|---|---|---|---|---|
| Clutch | Non-human identity: agent credentials, permissions, misuse | ~$28.5M ($8.5M seed, $20M Series A Jan 2025 at $85M) | ~$10M | ~$500M to Palo Alto Networks, talks reported Nov 2026 |
| Zenity | Agent governance console across SaaS/cloud/identity | ~$38M+ across seed→B | not public | not public |
| Reco | SaaS/identity posture for AI + human identities | ~$30M+ | not public | not public |
| Entro, Hush, Asymptote | Agent identity, runtime guardrails, agent discovery | early rounds | not public | not public |

Clutch is three years old. $500M ÷ ~$10M ARR ≈ **50×**. That multiple is not a
compliment to their code. It is the price a giant pays for (a) a number on an ARR
line and (b) a team already inside the buying relationships it needs to own.

**The lesson most people get wrong:** they did not win by being better. They won by
reaching ~$10M of recurring revenue in a category Palo Alto had publicly said it
would buy its way into ("I have cash. I have market cap. So I can go buy them.")
— Nikesh Arora, ICONIQ fireside, quoted Nov 2026.

## 2. The arithmetic you are actually signing up for

A security company is priced on ARR. At a strong 20–50× multiple:

| Exit you want | ARR you must be at | Roughly how many customers |
|---|---|---|
| $50M | ~$1.5M | 40–100 teams at $15k–40k, or ~1,500 self-serve at $1k |
| $200M | ~$5M | 150–300 teams |
| $500M | ~$10M | 250–500 teams, or 80 enterprise at $125k |
| $2B | ~$40M+ | needs a category you own, not a feature |

$10M ARR does not come from a good README. It comes from roughly 250–500 buying
organisations, a repeatable sales motion, and 3–5 years. Clutch got there in three
because they started with $8.5M and a founding team that had already sold to these
buyers before.

So: yes, the ambition is legitimate and the path exists. The path is
**"reach ~$10M ARR in a category a giant must own"**, and the first 20 customers are
won by product, while customers 21 through 500 are won by contracts, trust and
distribution. Product quality is maybe 15% of the distance.

## 3. The gates that are closed today (and are not about code)

These are the real reasons the plan was "free open source" — not ideology. Free
costs nothing to distribute and needs no entity to sell.

1. **You cannot sign a contract.** A minor in Nepal cannot enter into a binding
   agreement. Enterprise procurement needs a signature on an MSA/DPA, plus a legal
   entity name, registration number, tax ID and a bank account on the invoice.
   Without that, a company literally cannot pay you, even if they want to.
2. **You cannot take a card payment.** Stripe and PayPal do not pay out to Nepal.
   eSewa and Khalti are domestic and do not bill foreign cards. So no self-serve
   SaaS checkout today, by any workaround.
3. **Trust gates.** Enterprise buyers for agent controls ask for a pen-test report,
   a SOC 2 or ISO report, insurance, and a vendor that will still exist in three
   years. That is 18–36 months away minimum, and it is bought, not written.
4. **Distribution.** The comps sell through outbound to CISOs. Clutch's edge was
   being in the room. Nobody in that room answers an email from an unknown
   individual with no entity.

None of this means stop. It means the first revenue has to be collected in a form
that does not need gates 1–3.

## 3.5 Age is not the gate — jurisdiction is

You are right that age is not the obstacle, and there is a public case that shows
it. **Vraelis** (a brand of "Foremake, Inc"), Folsom, California, founder
**Nishanth Dasari**, listed at 15–16. Verified: shipped products (Prompto, Contour,
Imprint), a real site and docs, Stripe Startups access through Supabase Select,
and terms governed by California law.

The money numbers need care before they become your benchmark:

- Enobul records a **US$5M valuation estimate as of 1 Nov 2026, "attributed to an
  attorney calculation"** and supplied by the company, after earlier self-reported
  estimates of ~$100k (Sept 2026) and "a few thousand dollars" (Aug 2026). An
  estimate is not a priced round.
- Tracxn lists **~$562k of *estimated* revenue**, a modelled figure, with total
  disclosed funding **$0** and one employee.
- The company's own `/terms` says plainly that **neither Vraelis nor "Foremake,
  Inc" has been incorporated** — "Inc" is part of a brand name.

So "already making millions" is not established. What *is* established is more
useful to copy: a 16-year-old shipped real products, wrote legal pages honest
enough to admit he is not incorporated, and got a publication to record a
valuation. None of that required anyone's permission.

What separates him from you is not age, it is **rails**: a US address, US payment
processing, US governing law, US timezones, and a market where buying software
from an individual is normal. Those are the same three gates from section 3 —
contract, payment, trust — and he cleared them by geography.

So the correction is: **gate 1 is not "you are 17", it is "a minor cannot legally
hold the money".** The fix is a guardian as signatory on a registered firm, which
is months of paperwork, not years of waiting. Nothing else on this ladder needs
age.

## 4. The ladder, honestly

### $0 → first $1 (this month, no entity needed)
Invoice-based, paid by **international bank wire or Wise/Remitly to a guardian-held
account**, not by card. Sell a narrow, finished thing:

- "Agent evidence pack": one week of wrapped agent sessions, an HTML report that
  verifies offline, and a one-page summary a manager can read. Price it as a
  one-off, e.g. **$300–600**, agreed over email, invoiced as a PDF.
- Buyer: a 5–50 person dev team already running a coding agent in CI, who needs to
  show *something* to their own boss or auditor. They do not need SOC 2 from you;
  they need a report.
- This is also the only version of the business a 17-year-old can lawfully run:
  it is a service, paid on invoice.

### first $1 → $50k ARR
- 20–50 paying teams. Self-serve licence keys (offline signed keys, no server, no
  account — which is also what the product already argues for).
- Price hypothesis to test, not validated: **$4,900/year Team** (up to 25 devs) for
  signed policy bundles, the CI gate, retention/export and a support address. No
  charge for the binary itself: the licence already permits free internal use at
  any size, so seats are the wrong axis (see `docs/PAID_TIER.md`). Adjust only from
  real conversations.
- This is where a **registered firm + guardian as signatory** becomes mandatory, and
  where you stop being able to do it alone on a phone.

### $50k → $1M ARR
- First real companies. Requires: entity, DPA, a written security questionnaire
  answer pack, someone who can be on a call in US/EU hours.
- Realistic structure: co-founder or advisor who is an adult and can sign, or a
  guardian-registered company with you as founder/director later.

### $1M → $10M ARR
- Capital, or revenue financing. A solo founder in Kathmandu with no entity does not
  reach this. Clutch spent $28.5M to get to $10M. Assume you need $2–10M or
  equivalent organic growth over 4–6 years.

## 5. Why "not open source" is right, and why "closed" is wrong

Free MIT means a cloud vendor can host your work and sell it, and you get nothing.
That is a real reason to leave MIT. But fully closed source kills the only
distribution advantage you have: developers can read, audit and try the binary
without a sales call, which is how a nobody gets the first 20 users.

The compromise already applied to this repo: **Functional Source License
(FSL-1.1-MIT)**.

- Free to read, run, modify and self-host for anything except competing with the
  product commercially.
- Paid for commercial/production use at team scale — that is the revenue line.
- Converts to plain MIT two years after each release, automatically. No hostage
  situation, no legal bill, and reviewers can still audit it.

This is exactly the Sentry/Codecov model: distribution stays free, the commercial
use is the product.

## 6. What to actually do in the next 30 days

1. Rip out the "free open-source counterpart" framing everywhere; it prices you at
   zero before anyone has talked to you.
2. Publish a pricing page with the three hypotheses above and a "talk to us" mailto.
   No checkout yet — you cannot take cards.
3. Rewrite the demo as a **buyer's** demo: a manager asks "what did the agent touch
   last week and can you prove it wasn't edited?" — one command, one verified report.
4. Send 20 short emails a day to teams that have an agent in CI. Offer the
   evidence pack, not a platform. Expect 1–2 replies per hundred.
5. Get to **one paid invoice** before touching anything else. One invoice is worth
   more than any amount of code, because it proves a stranger will pay.
6. Only after 3 paid pilots: registered firm, guardian signatory, bank account that
   can receive foreign wire, then licence keys.

## 7. The honest answer to "why can't I?"

You can. The constraint is not talent or product — you already built something with
223 checks, kernel confinement and a verifiable log, which is more than most seed
startups have. The constraint is that $500M exits are bought for ARR and trust, and right now
there is no legal way to bank a customer's money: no entity, no signatory, no card
rails. That is a paperwork problem with a known fix — a guardian-backed registered
firm and wire invoices — not a talent problem, and not an age problem.

That is a solvable 6–12 month problem, in this order: **one paid invoice → registered
firm → licence keys → 20 customers → first company contract**. Skip to "build more
features and hope Palo Alto notices" and the ARR line stays at zero, and zero ARR is
worth 0× not 50×.

## Sources (all accessed December 2026)

- TechCrunch, 5 Nov 2026 — Palo Alto in talks to buy Clutch for $500M; Clutch last
  valued $85M (Jan 2025), ARR approaching $10M, ≈50× ARR.
  https://techcrunch.com/2026/11/05/palo-alto-networks-in-talks-to-buy-ai-agent-security-startup-clutch-for-500m
- Calcalist, 5–6 Nov 2026 — same talks; Arora's "I have cash, I have market cap"
  quote; ~40 companies racing on agent controls.
- Dealroom, 5 Nov 2026 — Clutch total raised ~$28.5M, founded late 2023, team and
  investor list.
- Clutch Security blog, 30 Jan 2025 — $20M Series A led by SignalFire, total $28.5M.
