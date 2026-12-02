"""Tests for plan gating and org summary."""
import os, io, uuid

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import Base, engine

Base.metadata.create_all(bind=engine)
client = TestClient(app)


def _token():
    from app.database import SessionLocal
    from app.models import User
    from app.auth import create_access_token
    db = SessionLocal()
    u = User(github_id=str(uuid.uuid4()), email=f"{uuid.uuid4()}@test.com", name="B")
    db.add(u); db.commit(); db.refresh(u)
    tok = create_access_token(u.id)
    uid = u.id
    db.close()
    return tok, uid


def _org(tok):
    r = client.post("/api/v1/orgs", headers={"Authorization": f"Bearer {tok}"}, json={"name": "O", "slug": "o" + str(uuid.uuid4())[:6]})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_billing_status_and_limits():
    tok, _ = _token()
    oid = _org(tok)
    h = {"Authorization": f"Bearer {tok}"}
    r = client.get(f"/api/v1/billing/{oid}/status", headers=h)
    assert r.status_code == 200
    body = r.json()
    assert body["plan"] == "free"
    assert body["limits"]["sessions"] == 10
    # plan gating: 11th session rejected
    for i in range(10):
        log = f'{{"v":2,"seq":1,"type":"proc.exec","hash":"h{i}"}}\n'
        rr = client.post("/api/v1/sessions/upload", headers=h,
                         files={"file": ("l.jsonl", io.BytesIO(log.encode()), "application/json")},
                         data={"org_id": oid})
        assert rr.status_code == 200, rr.text
    log = '{"v":2,"seq":1,"type":"proc.exec","hash":"h11"}\n'
    rr = client.post("/api/v1/sessions/upload", headers=h,
                     files={"file": ("l.jsonl", io.BytesIO(log.encode()), "application/json")},
                     data={"org_id": oid})
    assert rr.status_code == 402


def test_org_summary():
    tok, _ = _token()
    oid = _org(tok)
    h = {"Authorization": f"Bearer {tok}"}
    log = '{"v":2,"seq":1,"type":"net.connect","decision":"deny","host":"evil.com","port":443,"hash":"h1"}\n'
    r = client.post("/api/v1/sessions/upload", headers=h,
                    files={"file": ("l.jsonl", io.BytesIO(log.encode()), "application/json")},
                    data={"org_id": oid})
    assert r.status_code == 200
    r = client.get(f"/api/v1/orgs/{oid}/summary", headers=h)
    assert r.status_code == 200
    body = r.json()
    assert body["sessions"] == 1
    assert "evil.com" in body["blocked_hosts"]