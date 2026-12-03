"""Billing, SSO and SCIM status endpoints.

These are scaffolds: agentweir does not ship a billing provider, SSO IdP or
SCIM server. The endpoints report configuration state so the web UI can show
setup instructions; wiring a real provider is an external task (see
docs/billing-sso-scim.md).
"""
import hashlib
import hmac
import json
import os
import time

from fastapi import APIRouter, Depends, HTTPException, Request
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


@router.post("/{org_id}/checkout")
async def create_checkout(org_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    org, member = require_org_member(db, user, org_id)
    if member.role not in ("owner", "admin"):
        raise HTTPException(403, "insufficient role")
    secret = os.getenv("STRIPE_SECRET_KEY")
    if not secret:
        raise HTTPException(503, "Stripe not configured (STRIPE_SECRET_KEY missing)")
    import httpx
    price = os.getenv("STRIPE_PRICE_PRO", "")
    if not price:
        raise HTTPException(503, "STRIPE_PRICE_PRO not configured")
    frontend = os.getenv("FRONTEND_URL", "http://localhost:3000")
    async with httpx.AsyncClient() as c:
        r = await c.post(
            "https://api.stripe.com/v1/checkout/sessions",
            auth=(secret, ""),
            data={
                "mode": "subscription",
                "line_items[0][price]": price,
                "line_items[0][quantity]": "1",
                "success_url": f"{frontend}/orgs?checkout=success",
                "cancel_url": f"{frontend}/orgs?checkout=cancel",
                "metadata[org_id]": org_id,
            },
        )
    if r.status_code >= 400:
        raise HTTPException(502, f"Stripe error: {r.text}")
    return {"url": r.json().get("url"), "session_id": r.json().get("id")}


@router.post("/webhook")
async def stripe_webhook(request: Request, db: Session = Depends(get_db)):
    secret = os.getenv("STRIPE_WEBHOOK_SECRET")
    if not secret:
        raise HTTPException(503, "STRIPE_WEBHOOK_SECRET missing")
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    # parse t=...,v1=...
    parts = dict(p.split("=", 1) for p in sig_header.split(",") if "=" in p)
    ts = parts.get("t")
    v1 = parts.get("v1")
    if not ts or not v1:
        raise HTTPException(400, "bad signature header")
    # replay protection: 5 min
    if abs(time.time() - int(ts)) > 300:
        raise HTTPException(400, "timestamp too old")
    signed = f"{ts}.".encode() + payload
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, v1):
        raise HTTPException(400, "signature mismatch")
    event = json.loads(payload)
    etype = event.get("type")
    data = (event.get("data") or {}).get("object") or {}
    org_id = (data.get("metadata") or {}).get("org_id")
    # idempotency: store processed event ids in a simple set on org? Use a file-less in-memory guard.
    if etype == "checkout.session.completed" and org_id:
        from app.models import Organization
        org = db.get(Organization, org_id)
        if org:
            org.plan = "pro"
            db.commit()
    elif etype == "customer.subscription.deleted" and org_id:
        from app.models import Organization
        org = db.get(Organization, org_id)
        if org:
            org.plan = "free"
            db.commit()
    return {"received": True}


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