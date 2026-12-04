"""Policy endpoints."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.deps import require_org_member, require_org_role
from app.models import Policy, User
from app.schemas import PolicyCreate, PolicyOut

ADMIN_ROLES = {"owner", "admin"}

router = APIRouter()


def _may_access(db: Session, user: User, policy: Policy, roles: set | None = None) -> Policy:
    """Return the policy if the user may use it, otherwise raise.

    Personal policies belong to their creator. Org policies belong to every
    member of the org; when ``roles`` is passed the call mutates and the user
    must hold one of those roles.
    """
    if policy.org_id:
        if roles is None:
            require_org_member(db, user, policy.org_id)
        else:
            require_org_role(db, user, policy.org_id, roles)
    elif policy.user_id != user.id:
        raise HTTPException(404, "policy not found")
    return policy


@router.post("", response_model=PolicyOut)
def create_policy(
    payload: PolicyCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.org_id:
        require_org_role(db, user, payload.org_id, ADMIN_ROLES)
    policy = Policy(
        user_id=user.id,
        org_id=payload.org_id,
        name=payload.name,
        content=payload.content,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


@router.get("", response_model=list[PolicyOut])
def list_policies(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    org_id: str | None = None,
):
    if org_id:
        require_org_member(db, user, org_id)
        q = db.query(Policy).filter(Policy.org_id == org_id)
    else:
        q = db.query(Policy).filter(Policy.user_id == user.id)
    return q.order_by(Policy.updated_at.desc()).all()


@router.get("/{policy_id}", response_model=PolicyOut)
def get_policy(
    policy_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    policy = db.get(Policy, policy_id)
    if policy is None:
        raise HTTPException(404, "policy not found")
    return _may_access(db, user, policy)


@router.put("/{policy_id}", response_model=PolicyOut)
def update_policy(
    policy_id: str,
    payload: PolicyCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    policy = db.get(Policy, policy_id)
    if policy is None:
        raise HTTPException(404, "policy not found")
    _may_access(db, user, policy, ADMIN_ROLES)
    policy.name = payload.name
    policy.content = payload.content
    policy.version += 1
    db.commit()
    db.refresh(policy)
    return policy


@router.delete("/{policy_id}")
def delete_policy(
    policy_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    policy = db.get(Policy, policy_id)
    if policy is None:
        raise HTTPException(404, "policy not found")
    _may_access(db, user, policy, ADMIN_ROLES)
    db.delete(policy)
    db.commit()
    return {"deleted": True}
