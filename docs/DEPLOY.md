# Deploy (M8)

## Environment variables

Secrets (never commit):
- `DATABASE_URL` — Postgres connection string.
- `SECRET_KEY` — JWT signing key.
- `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_OAUTH_REDIRECT`.
- `FRONTEND_URL`.
- Optional: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `SLACK_WEBHOOK_URL`.

Non-secret config:
- `CORS_ORIGINS`, `APP_NAME`, `APP_VERSION`.

## Checklist
- [ ] Create GitHub OAuth app (see GITHUB_OAUTH_SETUP.md).
- [ ] Provision Postgres; run migrations (alembic).
- [ ] Set all env vars in the host's secret store.
- [ ] Build web with `NEXT_PUBLIC_API_URL` pointing at the API.
- [ ] Deploy API and web.
- [ ] Smoke test: /health, login, push a session, verify chain.
- [ ] Set up backups and a restore drill.
- [ ] Configure retention/deletion per docs/DATA.md.

Do NOT deploy without explicit approval.
