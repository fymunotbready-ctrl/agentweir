# NEEDS_HUMAN

Items requiring human accounts/decisions. Never attempted by the agent.

- Next release: push tag `v0.4.0`. The version and install pins are set on
  `main`; the release workflow builds the binaries and `SHA256SUMS`. Until then,
  `install.sh` fetches `v0.3.0`, which does not contain the current commands.
- GitHub Pages: enable it from `main` and `/site`. Do not publish `/docs`.
- Demo recording and launch posts: follow `docs/LAUNCH.md`.
- GitHub OAuth app: create at github.com/settings/developers, set GITHUB_CLIENT_ID/SECRET/REDIRECT. Steps: docs/GITHUB_OAUTH_SETUP.md.
- Homebrew tap: create repo fymunotbready-ctrl/homebrew-agentweir, set HOMEBREW_TAP_TOKEN. See RELEASING.md.
- Hosting: choose provider (Fly.io/Render/VPS), create account, set DNS/domain.
- Independent security review: engage a reviewer; no certification claims until then.
- Trademark/domain check for 'AgentWeir'.
- Stripe keys for billing (if wiring real payments).
- M6 target framework list (design partners).
- macOS versions other than the two CI runners, if you want that claim.
- Live LLM API key (optional).

