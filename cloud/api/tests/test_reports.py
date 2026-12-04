"""Focused tests for the session summary / hall / report endpoints."""
import os
import io

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import Base, engine

Base.metadata.create_all(bind=engine)

client = TestClient(app)


import uuid

def _token() -> str:
    from app.database import SessionLocal
    from app.models import User
    from app.auth import create_access_token
    db = SessionLocal()
    gid = str(uuid.uuid4())
    u = User(github_id=gid, email=f"{gid}@test.com", name="Reports")
    db.add(u)
    db.commit()
    db.refresh(u)
    tok = create_access_token(u.id)
    db.close()
    return tok


def _upload(token, log):
    headers = {"Authorization": f"Bearer {token}"}
    r = client.post(
        "/api/v1/sessions/upload",
        headers=headers,
        files={"file": ("log.jsonl", io.BytesIO(log.encode()), "application/json")},
        data={"name": "r"},
    )
    assert r.status_code == 200, r.text
    return headers, r.json()["session_id"]


def test_summary():
    token = _token()
    log = (
        '{"v":2,"seq":1,"type":"net.connect","decision":"deny","host":"evil.com","port":443,"hash":"h1"}\n'
        '{"v":2,"seq":2,"type":"proc.exec","host":null,"hash":"h2"}\n'
    )
    headers, sid = _upload(token, log)
    r = client.get(f"/api/v1/sessions/{sid}/summary", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["event_count"] == 2
    assert body["blocked_hosts"] == ["evil.com"]
    assert body["hosts"] == ["evil.com"]
    assert body["types"]["net.connect"] == 1
    assert body["decisions"]["deny"] == 1


def test_hall_flags():
    token = _token()
    log = (
        '{"v":2,"seq":1,"type":"net.connect","decision":"deny","host":"evil.com","port":443,"hash":"h1"}\n'
        '{"v":2,"seq":2,"type":"file.delete","hash":"h2"}\n'
        '{"v":2,"seq":3,"type":"proc.stdout","layer":"emit","confidence":"best_effort","hash":"h3"}\n'
    )
    headers, sid = _upload(token, log)
    r = client.get(f"/api/v1/sessions/{sid}/hall", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["pass"] is False
    assert body["flags"] >= 3
    flagged = {i["flag"]: i["count"] for i in body["items"] if i["status"] == "flag"}
    assert flagged["blocked network connections"] == 1
    assert flagged["file deletions"] == 1
    assert flagged["self-reported (best_effort) records"] == 1


def test_hall_clean():
    token = _token()
    log = '{"v":2,"seq":1,"type":"proc.exec","hash":"h1"}\n'
    headers, sid = _upload(token, log)
    r = client.get(f"/api/v1/sessions/{sid}/hall", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["pass"] is True
    assert body["flags"] == 0


def test_report():
    token = _token()
    log = (
        '{"v":2,"seq":1,"type":"net.connect","decision":"deny","host":"evil.com","port":443,"bytes_in":10,"bytes_out":0,"hash":"h1"}\n'
        '{"v":2,"seq":2,"type":"net.connect","decision":"allow","host":"ok.com","port":443,"bytes_in":0,"bytes_out":5,"hash":"h2"}\n'
    )
    headers, sid = _upload(token, log)
    r = client.get(f"/api/v1/sessions/{sid}/report", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["records"] == 2
    assert body["summary"]["net_block"] == 1
    hosts = {h["host"]: h for h in body["hosts"]}
    assert hosts["evil.com"]["blocked"] == 1
    assert hosts["evil.com"]["bytes_in"] == 10
    assert hosts["ok.com"]["allowed"] == 1
    assert hosts["ok.com"]["bytes_out"] == 5
    assert "narrative" in body
    assert "flagged_events" in body
    assert body["flagged_events"] == [] or isinstance(body["flagged_events"], list)


def test_endpoints_404_for_other_user():
    token = _token()
    log = '{"v":2,"seq":1,"type":"proc.exec","hash":"h1"}\n'
    headers, sid = _upload(token, log)
    # different user
    other = _token()
    oh = {"Authorization": f"Bearer {other}"}
    for path in ("summary", "hall", "report"):
        r = client.get(f"/api/v1/sessions/{sid}/{path}", headers=oh)
        assert r.status_code == 404, (path, r.status_code)
