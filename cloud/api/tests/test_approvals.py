"""Tests for approval inbox."""
import os, uuid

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
    u = User(github_id=str(uuid.uuid4()), email=f"{uuid.uuid4()}@t.com", name="A")
    db.add(u); db.commit(); db.refresh(u)
    tok = create_access_token(u.id)
    uid = u.id
    db.close()
    return tok, uid


def _org(tok):
    r = client.post("/api/v1/orgs", headers={"Authorization": f"Bearer {tok}"}, json={"name": "O", "slug": "o" + str(uuid.uuid4())[:6]})
    return r.json()["id"]


def test_approval_flow():
    tok, uid = _token()
    oid = _org(tok)
    h = {"Authorization": f"Bearer {tok}"}
    # create
    r = client.post("/api/v1/approvals", headers=h, json={"org_id": oid, "action_type": "tool.call", "payload": "{}"})
    assert r.status_code == 200
    aid = r.json()["id"]
    # list pending
    r = client.get(f"/api/v1/approvals?org_id={oid}", headers=h)
    assert r.status_code == 200
    assert any(a["id"] == aid for a in r.json())
    # approve
    r = client.post(f"/api/v1/approvals/{aid}/decide", headers=h, json={"decision": "approved"})
    assert r.status_code == 200
    assert r.json()["status"] == "approved"
    # cannot decide again
    r = client.post(f"/api/v1/approvals/{aid}/decide", headers=h, json={"decision": "denied"})
    assert r.status_code == 409


def test_approval_cross_org_forbidden():
    tok1, _ = _token()
    tok2, _ = _token()
    oid1 = _org(tok1)
    oid2 = _org(tok2)
    h1 = {"Authorization": f"Bearer {tok1}"}
    h2 = {"Authorization": f"Bearer {tok2}"}
    r = client.post("/api/v1/approvals", headers=h1, json={"org_id": oid1, "action_type": "tool.call", "payload": "{}"})
    aid = r.json()["id"]
    r = client.get(f"/api/v1/approvals?org_id={oid1}", headers=h2)
    assert r.status_code == 403
    r = client.post(f"/api/v1/approvals/{aid}/decide", headers=h2, json={"decision": "approved"})
    assert r.status_code in (403, 404)
