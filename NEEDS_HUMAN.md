# NEEDS_HUMAN

Items requiring human accounts/decisions. Never attempted by the agent.

- Release: v0.4.0 is published at
  https://github.com/fymunotbready-ctrl/agentweir/releases/tag/v0.4.0. Its four
  tarballs and `SHA256SUMS` were checked against the downloaded files, and the
  Linux x86_64 binary reports 0.4.0. `install.sh` now fetches v0.4.0. No next
  release is planned yet.
- GitHub Pages is live at https://fymunotbready-ctrl.github.io/agentweir/
  (built from `main` and `/site`). Do not publish `/docs`.
- Launch posts: follow `docs/LAUNCH.md`. There is no demo video.
- GitHub OAuth app: create at github.com/settings/developers, set GITHUB_CLIENT_ID/SECRET/REDIRECT. Steps: docs/GITHUB_OAUTH_SETUP.md.
- Homebrew tap: create repo fymunotbready-ctrl/homebrew-agentweir, set HOMEBREW_TAP_TOKEN. See RELEASING.md.
- Hosting: choose provider (Fly.io/Render/VPS), create account, set DNS/domain.
- Independent security review: engage a reviewer; no certification claims until then.
- Trademark/domain check for 'AgentWeir'.
- Stripe keys for billing (if wiring real payments).
- M6 target framework list (design partners).
- macOS versions other than the two CI runners, if you want that claim.
- Live LLM API key (optional).

