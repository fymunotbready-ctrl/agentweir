# AgentWeir Cloud

Hosted audit-log viewer and policy manager for [agentweir](../README.md).
The CLI stays local; this service ingests its JSONL audit logs, verifies the
hash chain server-side, and gives teams a dashboard to review sessions, hosts
contacted, blocked attempts, and policies.

## Status

Early scaffold (v0.1). Backend API is functional; the web dashboard is a
placeholder pending a full design. Not production-ready.

## Run locally

```sh
cd cloud
cp .env.example .env  # fill in GitHub OAuth creds (optional for dev)
docker compose up --build
```

- API: http://localhost:8000 (docs at /docs)
- Web: http://localhost:3000

Or run the API without Docker:

```sh
cd cloud/api
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
DATABASE_URL="sqlite:///./dev.db" SECRET_KEY="dev" uvicorn app.main:app --reload
```

## CLI usage

```sh
export AGENTWEIR_API=http://localhost:8000
export AGENTWEIR_TOKEN=<jwt from /api/v1/auth/github/callback>
agentweir run --policy p.conf --log audit.jsonl -- ./my-agent
agentweir push --log audit.jsonl --name "run-1" --agent my-agent
agentweir pull --session <id> --out pulled.json
```

## API

| Method | Path | Purpose |
|---|---|---|
| GET | /health | Liveness |
| GET | /api/v1/auth/github | Start GitHub OAuth |
| GET | /api/v1/auth/github/callback | OAuth callback (issues JWT) |
| GET | /api/v1/auth/me | Current user |
| POST | /api/v1/sessions | Create session |
| GET | /api/v1/sessions | List sessions |
| GET | /api/v1/sessions/{id} | Session detail |
| GET | /api/v1/sessions/{id}/events | Events |
| GET | /api/v1/sessions/{id}/hosts | Host summary |
| GET | /api/v1/sessions/{id}/summary | Event summary (counts by type/layer/decision) |
| GET | /api/v1/sessions/{id}/hall | Hall-monitor scan (flags) |
| GET | /api/v1/sessions/{id}/report | Hosts + summary for dashboards |
| POST | /api/v1/sessions/upload | Upload a JSONL audit log |
| GET/POST/PUT/DELETE | /api/v1/policies | Policy CRUD |
| GET/POST | /api/v1/orgs | Organization management |

## Tests

```sh
cd cloud/api
DATABASE_URL="sqlite:///./test.db" SECRET_KEY="test" python -m pytest
```

## Deploy

See `docker-compose.yml`. For production, set `SECRET_KEY`, `DATABASE_URL`,
and GitHub OAuth credentials via environment variables. Run behind a reverse
proxy (Caddy/nginx) with TLS.
EOF
echo done