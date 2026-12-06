# Deploying AgentWeir Cloud

## Local (one command)

```
cd cloud
cp .env.example .env
# edit .env: set SECRET_KEY; leave GitHub vars empty to skip OAuth
docker compose up --build
```

- API: http://localhost:8000 (health: /health)
- Web: http://localhost:3000
- Postgres data persists in the `pgdata` volume.

No GitHub OAuth app is required: email/password login works out of the box.

## Fly.io / Render / VPS

1. Provision Postgres (managed or container). Set `DATABASE_URL` to a `postgresql+psycopg://...` URL.
2. Set `SECRET_KEY` to a long random string (never commit it).
3. Build and run the API image from `cloud/api/Dockerfile`, exposing port 8000.
4. Build and run the web image from `cloud/web/Dockerfile`, setting `NEXT_PUBLIC_API_URL` to the public API URL.
5. (Optional) Set `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` / `GITHUB_OAUTH_REDIRECT` to enable GitHub OAuth; otherwise leave empty.
6. Put a reverse proxy (Caddy/nginx) in front for TLS. The API's CORS list (`CORS_ORIGINS`) must include the public web origin.

## Notes

- Schema changes are applied at startup via `create_all` + an additive column sync (`ensure_schema`). Dropping/renaming/retyping a column still needs a manual migration.
- No Alembic migration tree is shipped despite the dependency; treat schema changes as additive.
- The cloud makes no outbound network calls except optional GitHub OAuth.
EOF