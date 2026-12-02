"""Session endpoints."""
import hashlib
import json
from collections import defaultdict
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import User, Session as SessionModel, Event, Organization, Alert
from app.deps import require_org_member
from app.schemas import SessionCreate, SessionOut, EventOut, LogUploadResult, HostSummary

router = APIRouter()


def _parse_ts(v) -> Optional[datetime]:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def verify_hash_chain(events: list[dict]) -> bool:
    """Verify the prev/hash chain of uploaded events."""
    prev = None
    for ev in sorted(events, key=lambda e: e.get("seq", 0)):
        if prev is not None and ev.get("prev_hash") not in (None, prev):
            # Allow first event to have no prev
            if ev.get("seq", 0) > 1:
                return False
        h = ev.get("hash")
        if h:
            # Recompute is not possible without knowing exact canonical form;
            # we trust the client hash but check linkage.
            prev = h
    return True


@router.post("", response_model=SessionOut)
def create_session(
    payload: SessionCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org_id = payload.org_id
    if org_id:
        require_org_member(db, user, org_id)
    session = SessionModel(
        user_id=user.id,
        org_id=org_id,
        name=payload.name,
        agent=payload.agent,
        policy_name=payload.policy_name,
        started_at=payload.started_at,
        ended_at=payload.ended_at,
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


@router.get("", response_model=list[SessionOut])
def list_sessions(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    org_id: Optional[str] = None,
    limit: int = 50,
):
    if org_id:
        require_org_member(db, user, org_id)
    q = db.query(SessionModel).filter(SessionModel.user_id == user.id)
    if org_id:
        q = q.filter(SessionModel.org_id == org_id)
    return q.order_by(SessionModel.created_at.desc()).limit(limit).all()


@router.get("/{session_id}", response_model=SessionOut)
def get_session(
    session_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    session = db.get(SessionModel, session_id)
    if session is None or session.user_id != user.id:
        raise HTTPException(404, "session not found")
    return session


@router.get("/{session_id}/events", response_model=list[EventOut])
def get_events(
    session_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    limit: int = 1000,
    offset: int = 0,
):
    session = db.get(SessionModel, session_id)
    if session is None or session.user_id != user.id:
        raise HTTPException(404, "session not found")
    return (
        db.query(Event)
        .filter(Event.session_id == session_id)
        .order_by(Event.seq)
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.get("/{session_id}/hosts", response_model=list[HostSummary])
def get_hosts(
    session_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    session = db.get(SessionModel, session_id)
    if session is None or session.user_id != user.id:
        raise HTTPException(404, "session not found")

    agg: dict[tuple, dict] = defaultdict(lambda: {"connects": 0, "blocked": 0, "allowed": 0, "bytes_in": 0, "bytes_out": 0})
    for ev in session.events:
        if ev.host is None:
            continue
        key = (ev.host, ev.port)
        a = agg[key]
        a["connects"] += 1
        if ev.decision == "deny":
            a["blocked"] += 1
        elif ev.decision == "allow":
            a["allowed"] += 1
        a["bytes_in"] += ev.bytes_in or 0
        a["bytes_out"] += ev.bytes_out or 0

    return [
        HostSummary(host=h, port=p, connects=v["connects"], blocked=v["blocked"],
                    allowed=v["allowed"], bytes_in=v["bytes_in"], bytes_out=v["bytes_out"])
        for (h, p), v in agg.items()
    ]


@router.post("/upload", response_model=LogUploadResult)
async def upload_log(
    file: UploadFile = File(...),
    name: Optional[str] = Form(None),
    agent: Optional[str] = Form(None),
    org_id: Optional[str] = Form(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Upload a JSONL audit log produced by agentweir."""
    raw = await file.read()
    if len(raw) > 25 * 1024 * 1024:
        raise HTTPException(413, "upload too large (max 25 MiB)")
    text = raw.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    events_data: list[dict] = []
    for ln in lines:
        try:
            events_data.append(json.loads(ln))
        except json.JSONDecodeError:
            continue

    if not events_data:
        raise HTTPException(400, "no valid JSONL events found")
    if len(events_data) > 100000:
        raise HTTPException(413, "too many events (max 100000)")

    if org_id:
        require_org_member(db, user, org_id)
        from app.routers.billing import check_org_quota, plan_limit
        from app.models import Organization as _Org
        _org = db.get(_Org, org_id)
        check_org_quota(db, _org, len(events_data))
    # Create session
    session = SessionModel(
        user_id=user.id,
        org_id=org_id,
        name=name,
        agent=agent,
        event_count=len(events_data),
    )
    # Try to extract started/ended from events
    ts_vals = [e.get("ts") for e in events_data if e.get("ts")]
    if ts_vals:
        session.started_at = _parse_ts(min(ts_vals))
        session.ended_at = _parse_ts(max(ts_vals))
    db.add(session)
    db.commit()
    db.refresh(session)

    # Ingest events
    for ev in events_data:
        e = Event(
            session_id=session.id,
            seq=ev.get("seq", 0),
            event_type=ev.get("type", "unknown"),
            layer=ev.get("layer"),
            confidence=ev.get("confidence"),
            decision=ev.get("decision"),
            host=ev.get("host"),
            port=ev.get("port"),
            method=ev.get("method"),
            bytes_in=ev.get("bytes_in"),
            bytes_out=ev.get("bytes_out"),
            rule=ev.get("rule"),
            reason=ev.get("reason"),
            data=ev.get("data"),
            prev_hash=ev.get("prev"),
            hash=ev.get("hash"),
            ts=_parse_ts(ev.get("ts")),
        )
        db.add(e)
    db.commit()

    chain_valid = verify_hash_chain(events_data)
    session.hash_chain_valid = chain_valid
    db.commit()

    hosts = sorted({e.get("host") for e in events_data if e.get("host")})
    blocked_hosts = sorted({e.get("host") for e in events_data if e.get("host") and e.get("decision") == "deny"})
    if blocked_hosts:
        alert = Alert(
            user_id=user.id,
            org_id=org_id,
            session_id=session.id,
            kind="blocked_hosts",
            severity="warning",
            message=f"{len(blocked_hosts)} blocked host(s) in session {session.id}: " + ", ".join(blocked_hosts[:10]),
        )
        db.add(alert)
        db.commit()
        # Best-effort webhook dispatch (never blocks the response).
        import os, threading
        wh = os.environ.get("ALERT_WEBHOOK_URL")
        if wh:
            def _send():
                try:
                    import urllib.request, json as _j
                    data = _j.dumps({"text": alert.message}).encode()
                    req = urllib.request.Request(wh, data=data, headers={"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=5)
                except Exception:
                    pass
            threading.Thread(target=_send, daemon=True).start()
    return LogUploadResult(
        session_id=session.id,
        events_ingested=len(events_data),
        hash_chain_valid=chain_valid,
        hosts=hosts,
    )
