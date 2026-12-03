"""AgentWeir Cloud API."""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.routers import auth, sessions, policies, orgs, health, reports, billing, alerts, approvals

app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(auth.router, prefix="/api/v1/auth", tags=["auth"])
app.include_router(sessions.router, prefix="/api/v1/sessions", tags=["sessions"])
app.include_router(reports.router, prefix="/api/v1/sessions", tags=["reports"])
app.include_router(policies.router, prefix="/api/v1/policies", tags=["policies"])
app.include_router(orgs.router, prefix="/api/v1/orgs", tags=["orgs"])
app.include_router(billing.router, prefix="/api/v1/billing", tags=["billing"])
app.include_router(alerts.router, prefix="/api/v1/alerts", tags=["alerts"])
app.include_router(approvals.router, prefix="/api/v1/approvals", tags=["approvals"])


@app.on_event("startup")
def on_startup():
    from app.database import Base, engine
    Base.metadata.create_all(bind=engine)
