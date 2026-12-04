"""Smoke tests for the AgentWeir cloud API."""
import hashlib
import os
import io
import uuid

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import ensure_schema

ensure_schema()

client = TestClient(app)


def _token() -> str:
    from app.database import SessionLocal
    from app.models import User
    from app.auth import create_access_token
    db = SessionLocal()
    # Unique per run so the suite can be re-run against an existing test DB.
    u = User(github_id=str(uuid.uuid4()), email=f"{uuid.uuid4()}@test.com", name="Smoke")
    db.add(u)
    db.commit()
    db.refresh(u)
    tok = create_access_token(u.id)
    db.close()
    return tok


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_auth_required():
    r = client.get("/api/v1/sessions")
    assert r.status_code == 401


def _seal(fields: str) -> str:
    """Finish a record the way agentweir does: hash the body, append the hash.

    `fields` is the record's JSON fields without the closing brace, ending in a
    comma.
    """
    digest = hashlib.sha256((fields[:-1] + "}").encode()).hexdigest()
    return f'{fields}"hash":"{digest}"}}'


def test_upload_and_hosts():
    token = _token()
    headers = {"Authorization": f"Bearer {token}"}
    log = _seal('{"v":2,"seq":1,"type":"net.connect","decision":"allow","host":"example.com","port":443,') + "\n"
    r = client.post(
        "/api/v1/sessions/upload",
        headers=headers,
        files={"file": ("log.jsonl", io.BytesIO(log.encode()), "application/json")},
        data={"name": "smoke", "agent": "test"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["events_ingested"] == 1
    assert body["hash_chain_valid"] is True

    sid = body["session_id"]
    r = client.get(f"/api/v1/sessions/{sid}/hosts", headers=headers)
    assert r.status_code == 200
    hosts = r.json()
    assert any(h["host"] == "example.com" for h in hosts)
