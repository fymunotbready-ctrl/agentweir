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


@router.get("/{org_id}/status")
def billing_status(
    org_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org, _ = require_org_member(db, user, org_id)
    return {
        "org_id": org_id,
        "plan": org.plan,
        "billing_email": org.billing_email,
        "billing_configured": False,
        "sso_configured": False,
        "scim_configured": False,
        "message": "Configure a billing provider (Stripe), IdP (OIDC/SAML) and SCIM "
                   "server externally; see docs/billing-sso-scim.md.",
    }