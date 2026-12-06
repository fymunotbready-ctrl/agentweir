"""Approval inbox endpoints."""
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.auth import get_current_user
from app.database import get_db
from app.models import User, Approval
from app.deps import require_org_member

router = APIRouter()

APPROVER_ROLES = {"owner", "admin", "approver"}


class ApprovalCreate(BaseModel):
    org_id: str | None = None
    session_id: str | None = None
    action_type: str
    payload: str | None = None
    timeout_seconds: int = 300


class ApprovalDecide(BaseModel):
    decision: str  # approved or denied
    reason: str | None = None


@router.post("")
def create_approval(
    payload: ApprovalCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.org_id:
        require_org_member(db, user, payload.org_id)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ap = Approval(
        org_id=payload.org_id,
        session_id=payload.session_id,
        action_type=payload.action_type,
        payload=payload.payload,
        requested_by=user.id,
        timeout_at=now + timedelta(seconds=payload.timeout_seconds),
    )
    db.add(ap)
    db.commit()
    db.refresh(ap)
    return {"id": ap.id, "status": ap.status}


@router.get("")
def list_approvals(
    org_id: str,
    status: str = "pending",
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_org_member(db, user, org_id)
    q = db.query(Approval).filter(Approval.org_id == org_id)
    if status:
        q = q.filter(Approval.status == status)
    rows = q.order_by(Approval.created_at.desc()).limit(100).all()
    return [
        {
            "id": a.id,
            "action_type": a.action_type,
            "payload": a.payload,
            "status": a.status,
            "requested_by": a.requested_by,
            "decided_by": a.decided_by,
            "decision_reason": a.decision_reason,
            "created_at": a.created_at,
            "timeout_at": a.timeout_at,
        }
        for a in rows
    ]


@router.get("/count")
def count_approvals(
    org_id: str,
    status: str = "pending",
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_org_member(db, user, org_id)
    q = db.query(Approval).filter(Approval.org_id == org_id)
    if status:
        q = q.filter(Approval.status == status)
    return {"count": q.count()}


@router.post("/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    payload: ApprovalDecide,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ap = db.get(Approval, approval_id)
    if ap is None:
        raise HTTPException(404, "approval not found")
    if ap.org_id:
        _, member = require_org_member(db, user, ap.org_id)
        if member.role not in APPROVER_ROLES:
            raise HTTPException(403, "not allowed to approve")
    elif ap.requested_by != user.id:
        # A personal approval has no org to check against, so only the user who
        # asked for it may decide.
        raise HTTPException(404, "approval not found")
    if ap.status != "pending":
        raise HTTPException(409, f"already {ap.status}")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if ap.timeout_at and now > ap.timeout_at:
        ap.status = "expired"
        db.commit()
        raise HTTPException(409, "approval expired (default deny)")
    if payload.decision not in ("approved", "denied"):
        raise HTTPException(400, "decision must be approved or denied")
    ap.status = payload.decision
    ap.decided_by = user.id
    ap.decided_at = now
    ap.decision_reason = payload.reason
    db.commit()
    # Audit entry: record the decision as an alert so it shows up in the inbox/history.
    if ap.org_id:
        from app.models import Alert
        db.add(Alert(
            user_id=user.id,
            org_id=ap.org_id,
            session_id=ap.session_id,
            kind="approval_decision",
            severity="info",
            message=f"Approval {ap.id} {payload.decision}: {payload.reason or ''}".strip(),
        ))
        db.commit()
    return {"id": ap.id, "status": ap.status, "reason": ap.decision_reason}
