# Dependency report (M7)

C++ core: no external dependencies (C++17 stdlib only). Build is reproducible given a C++17 compiler.

Cloud API (cloud/api/requirements.txt): fastapi>=0.115, uvicorn, sqlalchemy>=2.0, alembic, psycopg, pydantic>=2.8, python-jose, httpx, python-multipart. Pinning to exact versions is recommended before release; run `pip freeze` in a clean venv and commit as requirements-lock.txt.

Cloud web: see cloud/web/package.json (Next.js). Run `npm ci` from lockfile.

Python tooling: standard library only (agent_scan, agenttrace, red-team).

Action: generate lockfiles and run dependency scans before release (HUMAN: choose scanner).
