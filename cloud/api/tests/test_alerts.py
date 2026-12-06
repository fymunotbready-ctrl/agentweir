import io
import os
import uuid

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import ensure_schema

ensure_schema()
client = TestClient(app)


def _token():
    from app.database import SessionLocal
    from app.models import User
    from app.auth import create_access_token
    db = SessionLocal()
    u = User(github_id=str(uuid.uuid4()), email=f"{uuid.uuid4()}@test.com", name="A")
    db.add(u)
    db.commit(); db.refresh(u)
    tok = create_access_token(u.id)
    db.close()
    return tok, u


def test_blocked_host_creates_alert():
    token, u = _token()
    headers = {"Authorization": f"Bearer {token}"}
    # create org
    r = client.post("/api/v1/orgs", json={"name": "o", "slug": f"o-{uuid.uuid4().hex[:6]}"}, headers=headers)
    assert r.status_code == 200
    org_id = r.json()["id"]
    log = '{"v":2,"seq":1,"type":"net.connect","decision":"deny","host":"evil.com","port":443,"hash":"%s"}\n' % ("0"*64)
    # make a valid hash
    import hashlib
    body = '{"v":2,"seq":1,"type":"net.connect","decision":"deny","host":"evil.com","port":443,'
    digest = hashlib.sha256((body[:-1] + "}").encode()).hexdigest()
    log = body + '"hash":"' + digest + '"}\n'
    r = client.post("/api/v1/sessions/upload", headers=headers,
                    files={"file": ("log.jsonl", io.BytesIO(log.encode()), "application/json")},
                    data={"name": "s", "agent": "t", "org_id": org_id})
    assert r.status_code == 200, r.text
    # alerts
    r = client.get(f"/api/v1/alerts?org_id={org_id}", headers=headers)
    assert r.status_code == 200
    alerts = r.json()
    assert any(a["kind"] == "blocked_hosts" for a in alerts)
