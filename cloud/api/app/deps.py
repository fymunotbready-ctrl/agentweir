"""Shared dependency helpers (org membership validation, etc.)."""
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import Organization, OrgMember, User


def require_org_member(db: Session, user: User, org_id: str):
    """Raise 404 if org missing, 403 if user is not a member; return (org, member)."""
    org = db.get(Organization, org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="org not found")
    member = (
        db.query(OrgMember)
        .filter(OrgMember.org_id == org_id, OrgMember.user_id == user.id)
        .first()
    )
    if member is None:
        raise HTTPException(status_code=403, detail="not a member of this organization")
    return org, member


def require_org_role(db: Session, user: User, org_id: str, allowed: set):
    org, member = require_org_member(db, user, org_id)
    if member.role not in allowed:
        raise HTTPException(status_code=403, detail="insufficient role")
    return org, member
