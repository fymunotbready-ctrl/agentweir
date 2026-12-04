"""Alert endpoints."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import User, Alert
from app.deps import require_org_member, require_org_role

router = APIRouter()


@router.get("")
def list_alerts(
    org_id: str | None = None,
    limit: int = 50,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Alert).filter(Alert.user_id == user.id)
    if org_id:
        require_org_member(db, user, org_id)
        q = q.filter(Alert.org_id == org_id)
    rows = q.order_by(Alert.created_at.desc()).limit(limit).all()
    return [
        {
            "id": a.id,
            "org_id": a.org_id,
            "session_id": a.session_id,
            "kind": a.kind,
            "severity": a.severity,
            "message": a.message,
            "created_at": a.created_at,
            "acknowledged": a.acknowledged,
        }
        for a in rows
    ]


@router.post("/{alert_id}/ack")
def ack_alert(
    alert_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    a = db.get(Alert, alert_id)
    if a is None or a.user_id != user.id:
        raise HTTPException(404, "alert not found")
    if a.org_id:
        require_org_role(db, user, a.org_id, {"owner", "admin", "approver"})
    a.acknowledged = True
    db.commit()
    return {"acknowledged": True}