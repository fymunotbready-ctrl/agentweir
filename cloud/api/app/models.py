"""Database models."""
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Text, DateTime, ForeignKey, Integer, Boolean, JSON, UniqueConstraint, Index,
)
from sqlalchemy.orm import relationship
from app.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=_uuid)
    github_id = Column(String, unique=True, nullable=True, index=True)
    email = Column(String, unique=True, nullable=True, index=True)
    name = Column(String, nullable=True)
    avatar_url = Column(String, nullable=True)
    password_hash = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now)
    updated_at = Column(DateTime(timezone=True), default=_now, onupdate=_now)

    memberships = relationship("OrgMember", back_populates="user", cascade="all, delete-orphan")
    sessions = relationship("Session", back_populates="user", cascade="all, delete-orphan")


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String, primary_key=True, default=_uuid)
    name = Column(String, nullable=False)
    slug = Column(String, unique=True, nullable=False, index=True)
    plan = Column(String, nullable=False, default="free")  # free, pro, enterprise
    billing_email = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now)

    members = relationship("OrgMember", back_populates="org", cascade="all, delete-orphan")
    sessions = relationship("Session", back_populates="org", cascade="all, delete-orphan")
    policies = relationship("Policy", back_populates="org", cascade="all, delete-orphan")


class OrgMember(Base):
    __tablename__ = "org_members"
    __table_args__ = (UniqueConstraint("org_id", "user_id", name="uq_org_member"),)

    id = Column(String, primary_key=True, default=_uuid)
    org_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role = Column(String, nullable=False, default="member")  # owner, admin, member, viewer
    joined_at = Column(DateTime(timezone=True), default=_now)

    org = relationship("Organization", back_populates="members")
    user = relationship("User", back_populates="memberships")


class Session(Base):
    __tablename__ = "sessions"

    id = Column(String, primary_key=True, default=_uuid)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    org_id = Column(String, ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    name = Column(String, nullable=True)
    agent = Column(String, nullable=True)
    policy_name = Column(String, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    ended_at = Column(DateTime(timezone=True), nullable=True)
    event_count = Column(Integer, default=0)
    hash_chain_valid = Column(Boolean, default=True)
    # None when the upload carried no checkpoint file.
    checkpoint_valid = Column(Boolean, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now)

    user = relationship("User", back_populates="sessions")
    org = relationship("Organization", back_populates="sessions")
    events = relationship("Event", back_populates="session", cascade="all, delete-orphan", order_by="Event.seq")


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (Index("ix_events_session_seq", "session_id", "seq"),)

    id = Column(String, primary_key=True, default=_uuid)
    session_id = Column(String, ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    seq = Column(Integer, nullable=False)
    event_type = Column(String, nullable=False, index=True)
    layer = Column(String, nullable=True)
    confidence = Column(String, nullable=True)
    decision = Column(String, nullable=True)
    host = Column(String, nullable=True, index=True)
    port = Column(Integer, nullable=True)
    method = Column(String, nullable=True)
    bytes_in = Column(Integer, nullable=True)
    bytes_out = Column(Integer, nullable=True)
    rule = Column(String, nullable=True)
    reason = Column(String, nullable=True)
    data = Column(JSON, nullable=True)
    prev_hash = Column(String, nullable=True)
    hash = Column(String, nullable=True)
    ts = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now)

    session = relationship("Session", back_populates="events")


class Policy(Base):
    __tablename__ = "policies"

    id = Column(String, primary_key=True, default=_uuid)
    org_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    name = Column(String, nullable=False)
    content = Column(Text, nullable=False)
    version = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), default=_now)
    updated_at = Column(DateTime(timezone=True), default=_now, onupdate=_now)

    org = relationship("Organization", back_populates="policies")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, default=_uuid)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    org_id = Column(String, ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    session_id = Column(String, ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    kind = Column(String, nullable=False, default="blocked_hosts")
    severity = Column(String, nullable=False, default="warning")  # info, warning, critical
    message = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_now)
    acknowledged = Column(Boolean, default=False)


class Approval(Base):
    __tablename__ = "approvals"

    id = Column(String, primary_key=True, default=_uuid)
    org_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True)
    session_id = Column(String, ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    action_type = Column(String, nullable=False)  # e.g. tool.call, file.delete
    payload = Column(Text, nullable=True)  # JSON, redacted
    status = Column(String, nullable=False, default="pending")  # pending, approved, denied, expired
    requested_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decided_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    decision_reason = Column(Text, nullable=True)
    timeout_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(String, primary_key=True, default=_uuid)
    org_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True)
    user_id = Column(String, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String, nullable=False, default="default")
    prefix = Column(String, nullable=False, index=True)
    key_hash = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_now)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    org = relationship("Organization")
    user = relationship("User")
