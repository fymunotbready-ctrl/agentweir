"""Session endpoints."""
import hashlib
import json
import re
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


HASH_TAG = ',"hash":"'
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _parse_chain(lines: list[str]) -> Optional[list[tuple[int, str]]]:
    """Recompute the audit hash chain from the uploaded bytes.

    agentweir hashes each record body (the JSON line without its trailing
    `,"hash":"<64 hex>"}`) and chains records through `prev`, so the sequence
    number and link are covered by the hash too. Recomputing here means editing
    an event and leaving its hash alone is caught on upload, instead of the
    server trusting whatever `hash` the client supplied.

    Rotated logs may start above seq 1: the first visible record anchors the
    chain (its own hash is checked, its `prev` cannot be). Returns the
    (seq, hash) pairs in file order, or None when a record or link is bad.
    """
    if not lines:
        return None
    chain: list[tuple[int, str]] = []
    prev: Optional[str] = None
    expect_seq: Optional[int] = None
    for line in lines:
        pos = line.rfind(HASH_TAG)
        if pos < 0 or len(line) != pos + len(HASH_TAG) + 64 + 2 or not line.endswith('"}'):
            return None
        digest = line[pos + len(HASH_TAG):pos + len(HASH_TAG) + 64]
        if _HEX64.fullmatch(digest) is None:
            return None
        body = line[:pos] + "}"
        if hashlib.sha256(body.encode("utf-8")).hexdigest() != digest:
            return None
        try:
            record = json.loads(body)
        except json.JSONDecodeError:
            return None
        seq = record.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            return None
        if expect_seq is not None and (seq != expect_seq or record.get("prev") != prev):
            return None
        prev = digest
        expect_seq = seq + 1
        chain.append((seq, digest))
    return chain


def verify_hash_chain(lines: list[str]) -> bool:
    """True when every record's hash recomputes and its link/seq are intact."""
    return _parse_chain(lines) is not None


def verify_checkpoint(raw: bytes, lines: list[str]) -> bool:
    """Check an uploaded `LOG.checkpoint` against the uploaded chain.

    A checkpoint records the chain as it stood when it was written: `seq` is the
    last record it covers, `last` that record's hash, `count` how many records
    the written chain held and `ts` when it was taken. We check that record
    `seq` is present in the upload with that hash, so a log cut short after the
    checkpoint, or a fully re-hashed rewrite made after it, is caught.

    `count` is informational only: rotation prunes the oldest segments, so a
    valid upload may hold fewer records than the checkpoint counted.

    An `hmac` in the checkpoint can only be checked with the writer's key, which
    this endpoint never receives; `agentweir verify LOG --key FILE` does that
    offline. A rewrite that also corrects the checkpoint is therefore not
    detectable from these two files alone. See docs/log-threat-model.md.
    """
    chain = _parse_chain(lines)
    if chain is None:
        return False
    try:
        cp = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(cp, dict) or cp.get("v") != 1:
        return False
    seq, count, last, ts = cp.get("seq"), cp.get("count"), cp.get("last"), cp.get("ts")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        return False
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        return False
    if not isinstance(last, str) or _HEX64.fullmatch(last) is None:
        return False
    if not isinstance(ts, str) or not ts:
        return False
    return any(s == seq and h == last for s, h in chain)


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
    checkpoint: Optional[UploadFile] = File(None),
    name: Optional[str] = Form(None),
    agent: Optional[str] = Form(None),
    org_id: Optional[str] = Form(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Upload a JSONL audit log produced by agentweir.

    An optional `checkpoint` file (`LOG.checkpoint`, from `agentweir
    checkpoint`) is checked against the uploaded chain.
    """
    raw = await file.read()
    if len(raw) > 25 * 1024 * 1024:
        raise HTTPException(413, "upload too large (max 25 MiB)")
    checkpoint_raw: Optional[bytes] = None
    if checkpoint is not None:
        checkpoint_raw = await checkpoint.read()
        if len(checkpoint_raw) > 64 * 1024:
            raise HTTPException(413, "checkpoint too large (max 64 KiB)")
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

    chain_valid = verify_hash_chain(lines)
    session.hash_chain_valid = chain_valid
    checkpoint_valid: Optional[bool] = None
    if checkpoint_raw is not None:
        checkpoint_valid = verify_checkpoint(checkpoint_raw, lines)
    session.checkpoint_valid = checkpoint_valid
    db.commit()

    hosts = sorted({e.get("host") for e in events_data if e.get("host")})
    blocked_hosts = sorted({e.get("host") for e in events_data if e.get("host") and e.get("decision") == "deny"})
    if blocked_hosts:
        meta = [h for h in blocked_hosts if "169.254.169.254" in h or h == "metadata.google.internal"]
        alert = Alert(
            user_id=user.id,
            org_id=org_id,
            session_id=session.id,
            kind="blocked_hosts",
            severity="critical" if meta else "warning",
            message=("metadata-IP attempt blocked: " if meta else "") +
                    f"{len(blocked_hosts)} blocked host(s) in session {session.id}: " + ", ".join(blocked_hosts[:10]),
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
        checkpoint_valid=checkpoint_valid,
        hosts=hosts,
    )
