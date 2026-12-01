"""Organization endpoints."""
import re
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import User, Organization, OrgMember
from app.schemas import OrgCreate, OrgOut, OrgMemberOut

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
    org = db.get(Organization, org_id)
    if org is None or org.id not in [m.org_id for m in user.memberships]:
        raise HTTPException(404, "org not found")
    return org


@router.get("/{org_id}/members", response_model=list[OrgMemberOut])
def list_members(
    org_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org = db.get(Organization, org_id)
    if org is None or org.id not in [m.org_id for m in user.memberships]:
        raise HTTPException(404, "org not found")
    out = []
    for m in org.members:
        out.append(OrgMemberOut(
            user_id=m.user_id,
            role=m.role,
            name=m.user.name if m.user else None,
            email=m.user.email if m.user else None,
        ))
    return out
