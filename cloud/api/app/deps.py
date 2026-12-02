"""Shared dependency helpers (org membership validation, etc.)."""
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import Organization, OrgMember, User


def require_org_member(db: Session, user: User, org_id: str):
    """Return (org, member) if user is a member of org_id, else raise."""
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


def user_org_ids(db: Session, user: User) -> set[str]:
    return {m.org_id for m in user.memberships}