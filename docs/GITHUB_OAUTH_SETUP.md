# GitHub OAuth Setup (HUMAN)

You (the founder) must create the GitHub OAuth app. Steps:

1. Go to GitHub → Settings → Developer settings → OAuth Apps → New OAuth App.
2. Application name: AgentWeir (or your company name).
3. Homepage URL: your deployed frontend URL (or http://localhost:3000 for dev).
4. Authorization callback URL: `{API_URL}/api/v1/auth/github/callback` (e.g. http://localhost:8000/api/v1/auth/github/callback).
5. Click Register. Copy Client ID and generate a Client Secret.
6. Set environment variables (never commit):
   - `GITHUB_CLIENT_ID`
   - `GITHUB_CLIENT_SECRET`
   - `GITHUB_OAUTH_REDIRECT` = the callback URL above
   - `FRONTEND_URL` = frontend origin
7. For local dev, use a separate dev OAuth app with callback http://localhost:8000/api/v1/auth/github/callback.
8. Restart the API. Test: visit /api/v1/auth/github → GitHub → callback → redirect to frontend with token.

Notes:
- PKCE + state are enforced in code (see auth.py).
- Credentials only via env vars; never in source.
- OIDC SSO is the next step; SAML/SCIM deferred until requested.
