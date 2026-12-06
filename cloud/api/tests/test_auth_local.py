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


def test_register_login_and_api_key():
    email = f"{uuid.uuid4()}@test.com"
    r = client.post("/api/v1/auth/register", json={"email": email, "password": "password123", "name": "T"})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # org created
    r = client.get("/api/v1/orgs", headers=headers)
    assert r.status_code == 200
    orgs = r.json()
    assert len(orgs) >= 1
    org_id = orgs[0]["id"]

    # api key
    r = client.post(f"/api/v1/orgs/{org_id}/api-keys", params={"name": "ci"}, headers=headers)
    assert r.status_code == 200, r.text
    key = r.json()["key"]
    assert key.startswith("aw_")

    # use api key
    r = client.get("/api/v1/orgs", headers={"X-API-Key": key})
    assert r.status_code == 200

    # login
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "password123"})
    assert r.status_code == 200
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong"})
    assert r.status_code == 401

    # rate limit-ish: not asserting 429 here
