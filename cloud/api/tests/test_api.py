"""Smoke tests for the AgentWeir cloud API."""
import os
import io

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import Base, engine

Base.metadata.create_all(bind=engine)

client = TestClient(app)


def _token() -> str:
    from app.database import SessionLocal
    from app.models import User
    from app.auth import create_access_token
    db = SessionLocal()
    u = User(github_id="999", email="smoke@test.com", name="Smoke")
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


def test_upload_and_hosts():
    token = _token()
    headers = {"Authorization": f"Bearer {token}"}
    log = '{"v":2,"seq":1,"type":"net.connect","decision":"allow","host":"example.com","port":443,"hash":"h1"}\n'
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
