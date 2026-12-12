# Launch kit (zero budget, phone only)

Operational checklist for shipping v0.4.0 publicly with no money, no card and no
laptop. Strategy and competitor analysis: `docs/COMPARISON.md`. Every hosting
option below has a free tier that does not require a payment card at signup.

## Current state (2026-12-10)

Done and in `main`:

- The CLI and every command in `README.md`, including the evidence bundle, the
  CI gate, signed policy bundles, timeline, fleet, licence lines and retention.
- 760 checks: 750 on Linux, plus the 10-check macOS seatbelt script. Both macOS
  runners (arm64 and Intel) pass the seatbelt check. The full macOS suite is
  informational and has one open Intel failure; it does not block the launch.
- `install.sh`, the release workflow, the Homebrew formula template, and the
  landing page at `index.html` (repository root, which is what Pages serves).
- The landing page is live at https://fymunotbready-ctrl.github.io/agentweir/.
- This launch kit, `docs/DEMO_SCRIPT.md`, `FINAL_REPORT.md` and `STATUS.md`.
- The v0.4.0 release is published at
  https://github.com/fymunotbready-ctrl/agentweir/releases/tag/v0.4.0 with four
  tarballs and `SHA256SUMS`. The checksums match the downloaded files and the
  Linux x86_64 binary reports 0.4.0. `install.sh` now fetches v0.4.0.

Still needs the account owner:

- Record the 60-90 second demo and upload it.
- Post the launch text below.

Nothing else on this page blocks a launch.

Buyer-facing pages added 2026-12-12: `pricing.html` (free / Team / Enterprise,
pilot by invoice), `trust.html` (data handling, access, supply chain, honest
gaps), and the sales assets `docs/ONE_PAGER.md`, `docs/SECURITY_QUESTIONNAIRE.md`,
`docs/PILOT_AGREEMENT.md` and `docs/GO_TO_MARKET.md`. Docker images publish to
GHCR from `.github/workflows/image.yml` on a tag or on `main`; check the first
Actions run before quoting `docker pull ghcr.io/fymunotbready-ctrl/agentweir`.

## What is being launched

The CLI is the product. `agentweir` installs from GitHub Releases, runs locally,
needs no account, and sends no telemetry. The licence is FSL-1.1-MIT (`LICENSE`):
free internal use for anyone, including companies of any size. The paid tier
(`docs/PAID_TIER.md`) sells features and support, never permission to run the
binary, so nothing in this launch depends on anyone paying. The cloud dashboard in `cloud/` is
**not** part of this launch: a multi-tenant service with password auth that one
person cannot watch from a phone is a liability, not a feature. Ship the compose
file for people who want it and leave the hosted version for later.

## Before anything else: the repository must be public

GitHub Pages on a free account does not publish from a private repository, and
`raw.githubusercontent.com` returns 404 for private files, so the `curl | sh`
one-liner cannot work until the repository is public. Settings → General →
Change visibility → Public. Read the history first: a commit cannot be made
private again, so check for keys, personal data and anything else that should
not be published, and rotate any credential that was ever committed.

The repository is public now.

## Assets, in order

1. A tagged release with Linux x86_64/arm64 and macOS binaries, plus
   `SHA256SUMS`, so `install.sh` works. GitHub Releases is free and can be created
   from the phone browser. `v0.4.0` is published; `v0.3.0` is the old release.
2. `README.md` with the 60-second demo, the honest limits block, and the
   comparison link. Done.
3. One recording, 90 seconds, following `docs/DEMO_RECORD_CHECKLIST.md`. Terminal
   only, no music, no logo animation. Recorded: <https://youtu.be/phzror3cAQA>,
   embedded on the home page and linked from `README.md` and `docs/GO_TO_MARKET.md`.
   The earlier take (<https://youtu.be/ie-9NYEVB54>) ends on a mistyped command;
   keep it Unlisted. The owner confirmed the final frame of `phzror3cAQA` shows
   `OK: ... chain valid`. The title and the custom thumbnail still need to be set
   in YouTube Studio (Step 6 of the checklist).
4. A single static page at `https://fymunotbready-ctrl.github.io/agentweir/` with
   the same headline, the install one-liner, the demo and the limits:
   `index.html` at the repository root. GitHub Pages is free and needs no card.
   The live source is **root**, not `/site`: with `/site` selected the site served
   the README instead, so the pages are published at the root next to `README.md`.
   Settings → Pages → Deploy from branch → `main` → `/ (root)`. Add the recording
   to the page when it is uploaded.

   **Never point Pages at `/docs`.** That folder is the commercial plan:
   `BUSINESS.md` (comps, ARR targets, exit math), `PAID_TIER.md` (pricing),
   `COMPARISON.md` and `ZENITY_AND_GAPS.md` (competitor strategy), plus the
   internal status PDF. Publishing `/docs` would serve all of it from a public
   URL with no undo. The landing page lives at the root, in `index.html`,
   `pricing.html` and `trust.html`; keep business material out of those files too.
5. A release note that says what is not done yet.

## Free hosting that does not ask for a card

| What | Where | Free tier | Card? | Use it for |
|---|---|---|---|---|
| Source, issues, releases, Pages | GitHub | Unlimited public repos, 2,000 CI minutes/month, Pages static hosting | No | Everything |
| Static landing page | Cloudflare Pages | Unlimited requests, 500 builds/month | No | Alternative to Pages; custom domain later |
| Demo report + docs | GitHub Pages | 1 GB, 100 GB/month | No | `report.html` samples |
| Docker demo of the evidence report | Hugging Face Spaces | Free CPU space, Docker SDK | No | "Try it without installing" |
| Postgres, if the API is ever hosted | Neon or Supabase free | 0.5 GB / paused projects | No | API experiments only |
| API process, if needed | Render free web service | Spins down when idle | No | Ephemeral demo, never "production" |
| CI | GitHub Actions | Public repos free | No | Already in use |

Do not put a free-tier API in front of real users' audit logs. Free tiers sleep,
lose data, and have no backup story, and a security product that quietly loses
evidence is worse than no product.

Phone-only workflow that works today:

- **Termux** (install from F-Droid, not the stale Play Store build):
  `pkg install git clang make curl python asciinema`. `make` builds the binary on
  an arm64 phone; expect a slow first build. This path has not been tested on a
  phone by the maintainer — treat it as "expected, unverified" until someone does.
- **GitHub web UI** for edits, releases, Pages, and reading CI logs. Draft long
  posts as GitHub issues so the phone keyboard is not the bottleneck.
- **asciinema** in Termux for the demo; `asciinema upload` returns a link, or
  screen-record the terminal.
- Avoid Codespaces and browser IDEs on a phone; they cost more attention than they
  save.

## Launch posts

Order matters: page and release first, then the post, so the first click lands on
something that runs.

**Show HN** (Tue–Thu, 19:00–21:00 NPT, which is morning in the US)

> **Show HN: AgentWeir – local default-deny and an audit log for AI coding agents**
>
> I kept reading incident write-ups where the only record of what an agent did was
> a chat transcript. So I built a small C++ tool that sits in front of an agent's
> network and MCP traffic: a host allowlist (default deny), an optional
> kernel-enforced network limit on Linux and a seatbelt profile on macOS, and a
> hash-chained JSONL log with a signed checkpoint so editing or truncating it is
> detectable.
>
> It is one binary, no account, no telemetry, source-available (FSL). `curl | sh` to a blocked
> request is about fifteen seconds. It does not inspect HTTPS content, it is not a
> sandbox by default, and it has not been independently reviewed — `docs/KNOWN_LIMITS.md`
> and the threat model are in the repo, and every claim there has a test.
>
> What I would like: someone to try to break the log, and someone who runs agents
> in CI to tell me what evidence they actually need.

**r/netsec / r/LocalLLaMA / r/mcp** — same body, shorter, disclosure line first
("I wrote this"). Read each subreddit's self-promotion rules before posting; if a
sub bans it, answer questions in existing threads instead and do not repost.

**Local** — Nepal: FOSS Nepal and Kathmandu developer/security meetups accept
short online talks; a ten-minute "what your coding agent asked for" demo with real
logs is enough. Offer it, do not wait to be invited.

## First 30 days

- **Week 1** — release, page, recording, README pass. Ask five people who use
  coding agents to install it and report the first thing that confused them.
- **Week 2** — Show HN plus two subreddits, one post each, spaced by days. Answer
  every comment the same day; that is the whole marketing budget.
- **Week 3** — publish "What 10 popular MCP servers ask for", produced by running
  the scanner and proxy against them. Numbers, method, limits, raw logs.
- **Week 4** — submit to `awesome-mcp-servers`, `awesome-ai-security`, and the
  OWASP GenAI community lists; open issues (not ads) in agent frameworks whose
  users ask "how do I know what my agent did".

Targets, honestly: 200 stars, 20 issues, 5 people on a 20-minute call, one talk.
Most launches get under 50 stars; anything above that is a signal to keep going,
not a verdict.

## First revenue (month 2, not launch week)

The point of the launch is not stars, it is the first invoice. Sequence and
pricing logic are in `docs/BUSINESS.md` and `docs/PAID_TIER.md`; in short:

1. Take the five people who got on a call and offer one narrow thing: an **agent
evidence pack** — the agent wrapped for a week, an HTML report that verifies
offline, and a one-page summary for their manager. $300–600, one-off.
2. Invoice it as a PDF and get paid by **bank wire** into a guardian-held or
registered-business account. No card processor is involved, because none works
from Nepal.
3. Send the report even if they do not pay, and ask what would have made it worth
$5,000. That answer is worth more than the invoice.
4. Only after three paid packs: put the Team tier on the site.

Do not raise prices, add tiers or write a pricing page before the first wire
lands. One stranger paying is the only validation that counts.

## What not to do

- Do not write "secure", "safe", "compliant", "certified", or "prevents data
  loss". `tests/test_wording.py` enforces part of this.
- Do not take money into a minor's personal account, and do not build a checkout.
  Stripe and PayPal do not receive money in Nepal, and Nepal Rastra Bank does not
  permit crypto payments. Take the first payments as **invoices paid by bank wire**
  into a guardian-held or registered-business account, with a PDF invoice and a
  one-line refund promise. Wire invoicing is legal today; card checkout is not.
- Do not host the cloud dashboard on a free tier and call it production.
- Do not buy ads, stars, or reviews. The product's only asset is that its claims
  survive checking.
