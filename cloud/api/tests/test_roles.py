"""Role enforcement tests."""
import os, uuid

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import ensure_schema

ensure_schema()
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


def _h(tok):
    return {"Authorization": f"Bearer {tok}"}


def _org(tok):
    r = client.post("/api/v1/orgs", headers=_h(tok),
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
    r = client.post("/api/v1/policies", headers=_h(member_tok),
                    json={"org_id": oid, "name": "p", "content": "mode = enforce"})
    assert r.status_code == 403


def test_admin_can_create_org_policy():
    owner_tok, _ = _user()
    admin_tok, admin_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, admin_id, "admin")
    r = client.post("/api/v1/policies", headers=_h(admin_tok),
                    json={"org_id": oid, "name": "p", "content": "mode = enforce"})
    assert r.status_code == 200


def test_viewer_can_request_but_cannot_decide_approval():
    owner_tok, _ = _user()
    viewer_tok, viewer_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, viewer_id, "viewer")
    # a viewer is a member, so requesting approval is allowed
    r = client.post("/api/v1/approvals", headers=_h(viewer_tok),
                    json={"org_id": oid, "action_type": "tool.call"})
    assert r.status_code == 200
    # but a viewer cannot decide it
    aid = r.json()["id"]
    r = client.post(f"/api/v1/approvals/{aid}/decide", headers=_h(viewer_tok),
                    json={"decision": "approved"})
    assert r.status_code == 403


def test_only_owner_changes_roles():
    owner_tok, _ = _user()
    admin_tok, admin_id = _user()
    target_tok, target_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, admin_id, "admin")
    _add_member(oid, target_id, "member")
    # admin cannot
    r = client.patch(f"/api/v1/orgs/{oid}/members/{target_id}?role=admin", headers=_h(admin_tok))
    assert r.status_code == 403
    # owner can
    r = client.patch(f"/api/v1/orgs/{oid}/members/{target_id}?role=approver", headers=_h(owner_tok))
    assert r.status_code == 200
    assert r.json()["role"] == "approver"


def test_non_member_cannot_touch_org_data():
    owner_tok, _ = _user()
    outsider_tok, _ = _user()
    oid = _org(owner_tok)
    assert client.get(f"/api/v1/orgs/{oid}", headers=_h(outsider_tok)).status_code == 403
    assert client.get(f"/api/v1/orgs/{oid}/summary", headers=_h(outsider_tok)).status_code == 403
    assert client.get(f"/api/v1/policies?org_id={oid}", headers=_h(outsider_tok)).status_code == 403
    assert client.get(f"/api/v1/alerts?org_id={oid}", headers=_h(outsider_tok)).status_code == 403
    assert client.get(f"/api/v1/approvals?org_id={oid}", headers=_h(outsider_tok)).status_code == 403


def test_org_policy_visible_to_members_but_writable_by_admins():
    owner_tok, _ = _user()
    admin_tok, admin_id = _user()
    member_tok, member_id = _user()
    oid = _org(owner_tok)
    _add_member(oid, admin_id, "admin")
    _add_member(oid, member_id, "member")
    r = client.post("/api/v1/policies", headers=_h(admin_tok),
                    json={"org_id": oid, "name": "p", "content": "mode = enforce"})
    pid = r.json()["id"]
    # members can read
    assert client.get(f"/api/v1/policies/{pid}", headers=_h(member_tok)).status_code == 200
    assert any(p["id"] == pid for p in client.get(f"/api/v1/policies?org_id={oid}",
                                                  headers=_h(member_tok)).json())
    # but only admins can write
    r = client.put(f"/api/v1/policies/{pid}", headers=_h(member_tok),
                   json={"org_id": oid, "name": "p2", "content": "mode = monitor"})
    assert r.status_code == 403
    assert client.delete(f"/api/v1/policies/{pid}", headers=_h(member_tok)).status_code == 403
    assert client.delete(f"/api/v1/policies/{pid}", headers=_h(admin_tok)).status_code == 200


def test_personal_approval_only_decidable_by_requester():
    requester_tok, _ = _user()
    other_tok, _ = _user()
    r = client.post("/api/v1/approvals", headers=_h(requester_tok),
                    json={"action_type": "tool.call"})
    assert r.status_code == 200
    aid = r.json()["id"]
    r = client.post(f"/api/v1/approvals/{aid}/decide", headers=_h(other_tok),
                    json={"decision": "approved"})
    assert r.status_code == 404
    r = client.post(f"/api/v1/approvals/{aid}/decide", headers=_h(requester_tok),
                    json={"decision": "approved"})
    assert r.status_code == 200


def test_last_owner_cannot_be_demoted():
    owner_tok, owner_id = _user()
    oid = _org(owner_tok)
    # sole owner cannot demote themselves
    r = client.patch(f"/api/v1/orgs/{oid}/members/{owner_id}?role=admin", headers=_h(owner_tok))
    assert r.status_code == 409

    # add a second owner, then the first can be demoted
    other_tok, other_id = _user()
    _add_member(oid, other_id, "owner")
    r = client.patch(f"/api/v1/orgs/{oid}/members/{owner_id}?role=admin", headers=_h(other_tok))
    assert r.status_code == 200
    assert r.json()["role"] == "admin"
    # now demoting the last remaining owner is blocked
    r = client.patch(f"/api/v1/orgs/{oid}/members/{other_id}?role=admin", headers=_h(other_tok))
    assert r.status_code == 409
