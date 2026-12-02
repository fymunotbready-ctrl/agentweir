"""Billing, SSO and SCIM status endpoints.

These are scaffolds: agentweir does not ship a billing provider, SSO IdP or
SCIM server. The endpoints report configuration state so the web UI can show
setup instructions; wiring a real provider is an external task (see
docs/billing-sso-scim.md).
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import User, Organization
from app.deps import require_org_member

router = APIRouter()


PLAN_LIMITS = {
    "free": {"sessions": 10, "events": 10000},
    "pro": {"sessions": 100, "events": 100000},
    "enterprise": {"sessions": None, "events": None},
}


def plan_limit(plan: str, key: str):
    limits = PLAN_LIMITS.get(plan or "free", PLAN_LIMITS["free"])
    return limits.get(key)


def check_org_quota(db, org, new_events: int = 0):
    """Raise HTTPException(402) if org would exceed its plan quota."""
    from fastapi import HTTPException
    from app.models import Session as SessionModel, Event
    from sqlalchemy import func
    plan = (org.plan if org else "free") or "free"
    max_sessions = plan_limit(plan, "sessions")
    max_events = plan_limit(plan, "events")
    if max_sessions is not None:
        cur = db.query(SessionModel).filter(SessionModel.org_id == org.id).count()
        if cur >= max_sessions:
            raise HTTPException(402, f"plan '{plan}' session limit reached ({max_sessions}); upgrade to add more")
    if max_events is not None:
        cur_events = (
            db.query(func.count(Event.id))
            .join(SessionModel, Event.session_id == SessionModel.id)
            .filter(SessionModel.org_id == org.id)
            .scalar()
            or 0
        )
        if cur_events + new_events > max_events:
            raise HTTPException(402, f"plan '{plan}' event limit reached ({max_events}); upgrade to add more")


@router.get("/{org_id}/status")
def billing_status(
    org_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org, _ = require_org_member(db, user, org_id)
    plan = (org.plan if org else "free") or "free"
    return {
        "org_id": org_id,
        "plan": plan,
        "billing_email": org.billing_email,
        "limits": PLAN_LIMITS.get(plan, PLAN_LIMITS["free"]),
        "billing_configured": False,
        "sso_configured": False,
        "scim_configured": False,
        "message": "Configure a billing provider (Stripe), IdP (OIDC/SAML) and SCIM "
                   "server externally; see docs/billing-sso-scim.md.",
    }