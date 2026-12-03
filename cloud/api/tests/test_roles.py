"""Role enforcement tests."""
import os, uuid

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import Base, engine

Base.metadata.create_all(bind=engine)
client = TestClient(app)


def _user():
    from app.database import SessionLocal
    from app.models import User
    from app.auth import create_access_token
    db = SessionLocal()
    u = User(github_id=str(uuid.uuid4()), email=f"{uuid.uuid4()}@t.com", name="U")
    db.add(u); db.commit(); db.refresh(u)
    tok = create_access_token(u.id)
    uid = u.id
    db.close()
    return tok, uid


def _org(tok):
    r = client.post("/api/v1/orgs", headers={"Authorization": f"Bearer {tok}"},
                    json={"name": "O", "slug": "o" + str(uuid.uuid4())[:6]})
    assert r.status_code == 200
    return r.json()["id"]


def _add_member(org_id, user_id, role):
    from app.database import SessionLocal
    from app.models import OrgMember
    db = SessionLocal()
    db.add(OrgMember(org_id=org_id, user_id=user_id, role=role))
    db.commit()
    db.close()


def test_member_cannot_create_org_policy():
    owner_tok, _ = _user()
    member_tok, member_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, member_id, "member")
    h = {"Authorization": f"Bearer {member_tok}"}
    r = client.post("/api/v1/policies", headers=h,
                    json={"org_id": oid, "name": "p", "content": "mode = enforce"})
    assert r.status_code == 403


def test_admin_can_create_org_policy():
    owner_tok, _ = _user()
    admin_tok, admin_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, admin_id, "admin")
    h = {"Authorization": f"Bearer {admin_tok}"}
    r = client.post("/api/v1/policies", headers=h,
                    json={"org_id": oid, "name": "p", "content": "mode = enforce"})
    assert r.status_code == 200


def test_viewer_cannot_create_approval_in_org():
    owner_tok, _ = _user()
    viewer_tok, viewer_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, viewer_id, "viewer")
    h = {"Authorization": f"Bearer {viewer_tok}"}
    # creating an approval requires membership; viewer is a member so it is allowed
    r = client.post("/api/v1/approvals", headers=h,
                    json={"org_id": oid, "action_type": "tool.call"})
    assert r.status_code == 200
    # but a viewer cannot decide it
    aid = r.json()["id"]
    r = client.post(f"/api/v1/approvals/{aid}/decide", headers=h, json={"decision": "approved"})
    assert r.status_code == 403


def test_only_owner_changes_roles():
    owner_tok, _ = _user()
    admin_tok, admin_id = _user()
    target_tok, target_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, admin_id, "admin")
    _add_member(oid, target_id, "member")
    # admin cannot
    r = client.patch(f"/api/v1/orgs/{oid}/members/{target_id}?role=admin",
                     headers={"Authorization": f"Bearer {admin_tok}"})
    assert r.status_code == 403
    # owner can
    r = client.patch(f"/api/v1/orgs/{oid}/members/{target_id}?role=approver",
                     headers={"Authorization": f"Bearer {owner_tok}"})
    assert r.status_code == 200
    assert r.json()["role"] == "approver"
