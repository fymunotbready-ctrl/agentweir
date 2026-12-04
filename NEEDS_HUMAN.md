# NEEDS_HUMAN

Items that cannot be completed without human action. Keep working on unblocked items.

## GitHub OAuth app
- Need: create a GitHub OAuth app for the cloud API.
- Why: cloud auth (`/api/v1/auth/github`) cannot issue real sessions without client id/secret.
- Steps: GitHub → Settings → Developer settings → OAuth Apps → New OAuth App; callback URL = deployed API origin + `/api/v1/auth/github/callback`.
- Where to put result: env vars `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` in the API deployment environment (not git). For local dev use `.env` (gitignored).
- Blocks: M5 real sign-in in production.

## Homebrew tap
- Need: create `fymunotbready-ctrl/homebrew-agentweir` repo and a tap token.
- Why: `brew tap ... && brew install agentweir` not available yet.
- Steps: see RELEASING.md.
- Where to put result: GitHub Actions secret `HOMEBREW_TAP_TOKEN`.
- Blocks: M7 distribution.

## Hosting / deployment target
- Need: choose and provision hosting for cloud API + web.
- Why: no production URL exists.
- Blocks: M8.

## Independent security review
- Need: external reviewer for threat model + code.
- Why: no compliance/security claims can be made without it.
- Blocks: M9 completion, any "secure" claim.

## Target framework list (M6)
- Need: list of agent frameworks design partners use.
- Why: M6 integration work is blocked pending this.
- Blocks: M6.

## LLM provider for trace reviewer (optional)
- Need: LLM API key if using the advisory trace reviewer in production.
- Why: `app/llm_reviewer.py` reads `LLM_API_KEY`/`OPENAI_API_KEY` (+ optional `LLM_BASE_URL`/`LLM_MODEL`); without it the endpoint returns 503.
- Where to put result: env vars in the API deployment environment (not git). For local dev use `.env` (gitignored).
- Blocks: M3 advisory reviewer in production (core deterministic hall monitor is unaffected).

## Real billing provider
- Need: Stripe (or equivalent) account + keys.
- Why: billing gating exists but no real provider wiring.
- Where to put result: secret env vars per DEPLOY.md; never in chat/git.
- Blocks: M8.