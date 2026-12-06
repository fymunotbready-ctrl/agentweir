"""Pydantic schemas."""
from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field


# ---- Auth ----
class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class RegisterIn(BaseModel):
    email: str
    password: str
    name: Optional[str] = None


class LoginIn(BaseModel):
    email: str
    password: str


class ApiKeyOut(BaseModel):
    id: str
    name: str
    prefix: str
    org_id: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class UserOut(BaseModel):
    id: str
    github_id: Optional[str] = None
    email: Optional[str] = None
    name: Optional[str] = None
    avatar_url: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


# ---- Orgs ----
class OrgCreate(BaseModel):
    name: str
    slug: str


class OrgOut(BaseModel):
    id: str
    name: str
    slug: str
    created_at: datetime

    model_config = {"from_attributes": True}


class OrgMemberOut(BaseModel):
    user_id: str
    role: str
    name: Optional[str] = None
    email: Optional[str] = None

    model_config = {"from_attributes": True}


# ---- Sessions ----
class SessionCreate(BaseModel):
    name: Optional[str] = None
    agent: Optional[str] = None
    policy_name: Optional[str] = None
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    org_id: Optional[str] = None


class SessionOut(BaseModel):
    id: str
    name: Optional[str] = None
    agent: Optional[str] = None
    policy_name: Optional[str] = None
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    event_count: int = 0
    hash_chain_valid: bool = True
    checkpoint_valid: Optional[bool] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class EventIn(BaseModel):
    seq: int
    type: str = Field(alias="event_type", default="unknown")
    layer: Optional[str] = None
    confidence: Optional[str] = None
    decision: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    method: Optional[str] = None
    bytes_in: Optional[int] = None
    bytes_out: Optional[int] = None
    rule: Optional[str] = None
    reason: Optional[str] = None
    data: Optional[dict[str, Any]] = None
    prev: Optional[str] = Field(default=None, alias="prev_hash")
    hash: Optional[str] = None
    ts: Optional[datetime] = None

    model_config = {"populate_by_name": True}


class EventOut(BaseModel):
    id: str
    seq: int
    event_type: str
    layer: Optional[str] = None
    confidence: Optional[str] = None
    decision: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    method: Optional[str] = None
    bytes_in: Optional[int] = None
    bytes_out: Optional[int] = None
    rule: Optional[str] = None
    reason: Optional[str] = None
    data: Optional[dict[str, Any]] = None
    prev_hash: Optional[str] = None
    hash: Optional[str] = None
    ts: Optional[datetime] = None

    model_config = {"from_attributes": True}


class LogUploadResult(BaseModel):
    session_id: str
    events_ingested: int
    hash_chain_valid: bool
    checkpoint_valid: Optional[bool] = None
    hosts: list[str] = []


# ---- Policies ----
class PolicyCreate(BaseModel):
    name: str
    content: str
    org_id: Optional[str] = None


class PolicyOut(BaseModel):
    id: str
    name: str
    content: str
    version: int
    org_id: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


# ---- Hosts summary ----
class HostSummary(BaseModel):
    host: str
    port: Optional[int] = None
    connects: int
    blocked: int
    allowed: int
    bytes_in: int = 0
    bytes_out: int = 0
