# NEEDS_HUMAN

Items requiring human accounts/decisions. Never attempted by the agent.

- GitHub Actions billing: the macOS jobs never start ("recent account payments
  have failed or your spending limit needs to be increased"). macOS minutes are
  paid on a private repo and free on a public one. Either fix Billing & plans,
  or make the repo public, or accept that the macOS build stays unverified.
  Until then, `docs/macos-confinement.md` is the only record of what to run.
- GitHub OAuth app: create at github.com/settings/developers, set GITHUB_CLIENT_ID/SECRET/REDIRECT. Steps: docs/GITHUB_OAUTH_SETUP.md.
- Homebrew tap: create repo fymunotbready-ctrl/homebrew-agentweir, set HOMEBREW_TAP_TOKEN. See RELEASING.md.
- Hosting: choose provider (Fly.io/Render/VPS), create account, set DNS/domain.
- Independent security review: engage a reviewer; no certification claims until then.
- Trademark/domain check for 'AgentWeir'.
- Stripe keys for billing (if wiring real payments).
- M6 target framework list (design partners).
- Live LLM API key (optional).

