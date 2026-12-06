"""Auth endpoints."""
import base64
import hashlib
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

import time
from collections import defaultdict, deque

from app.auth import (
    create_access_token,
    get_current_user,
    github_oauth_user,
    hash_password,
    verify_password,
)
from app.schemas import LoginIn, RegisterIn, TokenResponse, UserOut
from app.config import settings
from app.database import get_db
from app.models import User, Organization, OrgMember


router = APIRouter()

# Simple in-memory rate limiter for password endpoints.
_rate_buckets: dict[str, deque] = defaultdict(deque)
_RATE_LIMIT = 10
_RATE_WINDOW = 60.0


def _rate_limit(request: Request) -> None:
    ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _rate_buckets[ip]
    while bucket and bucket[0] < now - _RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= _RATE_LIMIT:
        raise HTTPException(status_code=429, detail="too many attempts, slow down")
    bucket.append(now)


def _make_org(db, user) -> None:
    org = Organization(name=f"{user.name or 'My'}'s org", slug=f"org-{user.id[:8]}")
    db.add(org)
    db.commit()
    db.refresh(org)
    db.add(OrgMember(org_id=org.id, user_id=user.id, role="owner"))
    db.commit()


@router.post("/register", response_model=TokenResponse)
def register(payload: RegisterIn, request: Request, db: Session = Depends(get_db)):
    _rate_limit(request)
    if db.query(User).filter(User.email == payload.email).first() is not None:
        raise HTTPException(status_code=409, detail="email already registered")
    if len(payload.password) < 8:
        raise HTTPException(status_code=400, detail="password too short")
    user = User(email=payload.email, name=payload.name or payload.email.split("@")[0],
                password_hash=hash_password(payload.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    _make_org(db, user)
    token = create_access_token(user.id)
    from app.config import settings
    return TokenResponse(access_token=token, expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)):
    _rate_limit(request)
    user = db.query(User).filter(User.email == payload.email).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="invalid credentials")
    token = create_access_token(user.id)
    from app.config import settings
    return TokenResponse(access_token=token, expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)


def _pkce_pair():
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return verifier, challenge


@router.get("/github")
def github_login(response: Response):
    """Redirect to GitHub OAuth with state and PKCE."""
    state = secrets.token_urlsafe(32)
    verifier, challenge = _pkce_pair()
    url = (
        "https://github.com/login/oauth/authorize"
        f"?client_id={settings.GITHUB_CLIENT_ID}"
        f"&redirect_uri={settings.GITHUB_OAUTH_REDIRECT}"
        "&scope=read:user,user:email"
        f"&state={state}"
        f"&code_challenge={challenge}"
        "&code_challenge_method=S256"
    )
    response = RedirectResponse(url)
    response.set_cookie("oauth_state", state, httponly=True, samesite="lax", max_age=600)
    response.set_cookie("oauth_verifier", verifier, httponly=True, samesite="lax", max_age=600)
    return response


@router.get("/github/callback")
async def github_callback(request: Request, code: str = Query(...), state: str = Query(...),
                         db: Session = Depends(get_db)):
    cookie_state = request.cookies.get("oauth_state")
    if not cookie_state or cookie_state != state:
        raise HTTPException(status_code=400, detail="invalid oauth state")
    verifier = request.cookies.get("oauth_verifier")
    profile = await github_oauth_user(code, verifier)

    user = db.query(User).filter(User.github_id == profile["github_id"]).first()
    if user is None:
        user = User(**profile)
        db.add(user)
        db.commit()
        db.refresh(user)
        org = Organization(name=f"{user.name or 'My'}'s org", slug=f"org-{user.id[:8]}")
        db.add(org)
        db.commit()
        db.refresh(org)
        db.add(OrgMember(org_id=org.id, user_id=user.id, role="owner"))
        db.commit()
    else:
        user.email = profile.get("email") or user.email
        user.name = profile.get("name") or user.name
        user.avatar_url = profile.get("avatar_url") or user.avatar_url
        db.commit()
        db.refresh(user)

    token = create_access_token(user.id)
    r = RedirectResponse(f"{settings.FRONTEND_URL}/auth/callback?token={token}")
    r.delete_cookie("oauth_state")
    r.delete_cookie("oauth_verifier")
    return r


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
