"""Organization endpoints."""
import re
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from collections import Counter, defaultdict
from app.models import User, Organization, OrgMember, Session as SessionModel, Event
from app.deps import require_org_member, require_org_role
from app.auth import make_api_key, hash_api_key
from app.models import ApiKey
from app.schemas import ApiKeyOut, OrgCreate, OrgOut, OrgMemberOut

router = APIRouter()


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return s or "org"


@router.post("", response_model=OrgOut)
def create_org(
    payload: OrgCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    slug = payload.slug or _slugify(payload.name)
    if db.query(Organization).filter(Organization.slug == slug).first():
        raise HTTPException(409, "slug already taken")
    org = Organization(name=payload.name, slug=slug)
    db.add(org)
    db.commit()
    db.refresh(org)
    db.add(OrgMember(org_id=org.id, user_id=user.id, role="owner"))
    db.commit()
    return org


@router.get("", response_model=list[OrgOut])
def list_orgs(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org_ids = [m.org_id for m in user.memberships]
    return db.query(Organization).filter(Organization.id.in_(org_ids)).all()


@router.get("/{org_id}", response_model=OrgOut)
def get_org(
    org_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org, _ = require_org_member(db, user, org_id)
    return org


@router.get("/{org_id}/members", response_model=list[OrgMemberOut])
def list_members(
    org_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org, _ = require_org_member(db, user, org_id)
    out = []
    for m in org.members:
        out.append(OrgMemberOut(
            user_id=m.user_id,
            role=m.role,
            name=m.user.name if m.user else None,
            email=m.user.email if m.user else None,
        ))
    return out


@router.patch("/{org_id}/members/{member_user_id}")
def set_member_role(
    org_id: str,
    member_user_id: str,
    role: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_org_role(db, user, org_id, {"owner"})
    if role not in ("owner", "admin", "member", "approver", "viewer"):
        raise HTTPException(400, "invalid role")
    m = db.query(OrgMember).filter(
        OrgMember.org_id == org_id, OrgMember.user_id == member_user_id
    ).first()
    if m is None:
        raise HTTPException(404, "member not found")
    # Guard the last owner: an org must always have at least one owner.
    if m.role == "owner" and role != "owner":
        owner_count = db.query(OrgMember).filter(
            OrgMember.org_id == org_id, OrgMember.role == "owner"
        ).count()
        if owner_count <= 1:
            raise HTTPException(409, "cannot remove the last owner")
    m.role = role
    db.commit()
    return {"user_id": m.user_id, "role": m.role}


@router.post("/{org_id}/api-keys")
def create_api_key(
    org_id: str,
    name: str = "default",
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org, _ = require_org_role(db, user, org_id, {"owner", "admin"})
    full, prefix, key_hash = make_api_key()
    key = ApiKey(org_id=org.id, user_id=user.id, name=name, prefix=prefix, key_hash=key_hash)
    db.add(key)
    db.commit()
    db.refresh(key)
    return {"id": key.id, "name": key.name, "prefix": prefix, "key": full, "created_at": key.created_at}


@router.get("/{org_id}/api-keys", response_model=list[ApiKeyOut])
def list_api_keys(
    org_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_org_member(db, user, org_id)
    return db.query(ApiKey).filter(ApiKey.org_id == org_id, ApiKey.revoked_at.is_(None)).all()


@router.delete("/{org_id}/api-keys/{key_id}")
def revoke_api_key(
    org_id: str,
    key_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_org_role(db, user, org_id, {"owner", "admin"})
    key = db.query(ApiKey).filter(ApiKey.id == key_id, ApiKey.org_id == org_id).first()
    if key is None:
        raise HTTPException(404, "api key not found")
    from datetime import datetime, timezone
    key.revoked_at = datetime.now(timezone.utc)
    db.commit()
    return {"revoked": True}


@router.get("/{org_id}/summary")
def org_summary(
    org_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate counts across all sessions in an org."""
    org, _ = require_org_member(db, user, org_id)
    sessions = db.query(SessionModel).filter(SessionModel.org_id == org_id).all()
    event_count = 0
    blocked = 0
    allowed = 0
    hosts: Counter = Counter()
    blocked_hosts = set()
    for s in sessions:
        for e in s.events:
            event_count += 1
            if e.decision == "deny":
                blocked += 1
            elif e.decision == "allow":
                allowed += 1
            if e.host:
                hosts[e.host] += 1
                if e.event_type == "net.connect" and e.decision == "deny":
                    blocked_hosts.add(e.host)
    return {
        "org_id": org_id,
        "org_name": org.name,
        "sessions": len(sessions),
        "event_count": event_count,
        "blocked": blocked,
        "allowed": allowed,
        "top_hosts": [{"host": h, "count": c} for h, c in hosts.most_common(10)],
        "blocked_hosts": sorted(blocked_hosts),
    }
