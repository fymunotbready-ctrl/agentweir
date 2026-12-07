# Paid tier: packaging and pricing hypotheses

Not validated. These are starting numbers to test against real buyers, not facts.
Do not quote them to a customer as a final price, and do not put any of them on the
landing page until at least one person has paid something.

## Why paid at all

The product records what an agent touched and produces a report a manager or
auditor can check offline. That is bought by whoever is accountable for the agent:
a team lead, a platform team, or an auditor. Individuals use it free; the money is
in teams, evidence retention and central policy.

## Tiers

| | Free (self-host, 1 person) | Pro (individual) | Team | Enterprise (later) |
|---|---|---|---|---|
| Binary + all local commands | yes | yes | yes | yes |
| Multi-day log retention | 7 days | 90 days | 1 year | as contracted |
| Verified evidence report (HTML/PDF) | yes, one-off | yes, scheduled | yes, scheduled + export | plus custom templates |
| Central policy across machines | – | – | yes (signed bundle) | yes + SSO |
| Audit trail of human approvals | – | local | shared | shared + retention |
| Support | community | email | email, 2 business days | named contact |
| Starting price (hypothesis) | $0 | $29/dev/mo or $290/yr | $990–4,900/yr by seat band | from $25k/yr |

Gating is enforced by **offline signed licence keys**, not a phone-home server. The
product's whole argument is "no account, no telemetry"; a licence check that calls
out would contradict it. Keys are Ed25519-signed, verified locally, and carry seat
count and expiry.

## What must exist before charging anyone

1. A licence key generator and a local verifier (offline, ~1 day of work).
2. A written page that says exactly what the paid tier adds, and what it does not.
3. An invoice PDF and a way to receive **bank wire** — card checkout is not
   available from Nepal, so do not design the funnel around Stripe.
4. A refund sentence. One line: 30 days, no questions.

## Order of operations (do not reorder)

1. One paid **evidence pack** delivered as a service (invoice, wire), $300–600.
2. Repeat it 3 times for 3 different teams.
3. Only then build licence keys, because now there is proof someone pays.
4. Only after 20 paying teams: central policy, then SSO.

## Explicitly not now

- Billing code in `cloud/` (Stripe, PLAN_LIMITS) until there is an entity that can
  legally receive money.
- Annual contracts, procurement paperwork, security questionnaires — 12+ months out.
- Anything priced per "discovered resource"; that is the incumbent model and it
  needs their data-plane integrations to work.

See `docs/BUSINESS.md` for the exit math and the legal gates this all sits behind.
