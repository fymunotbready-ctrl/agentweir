"""Auth endpoints."""
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.auth import create_access_token, get_current_user, github_oauth_user
from app.config import settings
from app.database import get_db
from app.models import User, Organization, OrgMember
from app.schemas import TokenResponse, UserOut

router = APIRouter()


@router.get("/github")
def github_login():
    """Redirect to GitHub OAuth."""
    url = (
        "https://github.com/login/oauth/authorize"
        f"?client_id={settings.GITHUB_CLIENT_ID}"
        f"&redirect_uri={settings.GITHUB_OAUTH_REDIRECT}"
        "&scope=read:user,user:email"
    )
    return RedirectResponse(url)


@router.get("/github/callback")
async def github_callback(code: str = Query(...), db: Session = Depends(get_db)):
    profile = await github_oauth_user(code)

    user = db.query(User).filter(User.github_id == profile["github_id"]).first()
    if user is None:
        user = User(**profile)
        db.add(user)
        db.commit()
        db.refresh(user)
        # Create a default org for new users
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
    # Redirect to frontend with token
    return RedirectResponse(f"{settings.FRONTEND_URL}/auth/callback?token={token}")


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
