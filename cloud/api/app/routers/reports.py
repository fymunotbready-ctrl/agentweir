"""Summary, hall-monitor and report endpoints for a session."""
from collections import Counter, defaultdict
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import User, Session as SessionModel, Event

router = APIRouter()


def _get_session(db, user, session_id):
    s = db.get(SessionModel, session_id)
    if s is None or s.user_id != user.id:
        raise HTTPException(404, "session not found")
    return s


@router.get("/{session_id}/summary")
def session_summary(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _get_session(db, user, session_id)
    events = s.events
    types = Counter(e.event_type for e in events)
    layers = Counter(e.layer for e in events)
    decisions = Counter(e.decision for e in events)
    hosts = sorted({e.host for e in events if e.host})
    blocked = sorted({e.host for e in events if e.event_type == "net.connect" and e.decision == "deny"})
    return {
        "session_id": session_id,
        "event_count": len(events),
        "hash_chain_valid": s.hash_chain_valid,
        "types": dict(types),
        "layers": dict(layers),
        "decisions": dict(decisions),
        "hosts": hosts,
        "blocked_hosts": blocked,
    }


@router.get("/{session_id}/hall")
def session_hall(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _get_session(db, user, session_id)
    events = s.events
    net_block = sum(1 for e in events if e.event_type == "net.connect" and e.decision == "deny")
    tool_deny = sum(1 for e in events if e.event_type == "tool.call" and e.decision == "deny")
    file_delete = sum(1 for e in events if e.event_type == "file.delete")
    emit = sum(1 for e in events if e.layer == "emit")
    large = sum(1 for e in events if (e.data or {}).get("large") is True)
    flags = 0
    items = []
    for label, n in [("blocked network connections", net_block), ("denied tool calls", tool_deny),
                     ("file deletions", file_delete), ("self-reported (best_effort) records", emit),
                     ("large files", large)]:
        if n > 0:
            flags += 1
            items.append({"flag": label, "count": n, "status": "flag"})
        else:
            items.append({"flag": label, "count": n, "status": "ok"})
    return {"session_id": session_id, "flags": flags, "items": items, "pass": flags == 0}


@router.get("/{session_id}/report")
def session_report(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _get_session(db, user, session_id)
    events = s.events
    # host table
    agg = defaultdict(lambda: {"connects": 0, "blocked": 0, "allowed": 0, "bytes_in": 0, "bytes_out": 0})
    for e in events:
        if e.host is None:
            continue
        a = agg[(e.host, e.port)]
        a["connects"] += 1
        if e.decision == "deny":
            a["blocked"] += 1
        elif e.decision == "allow":
            a["allowed"] += 1
        a["bytes_in"] += e.bytes_in or 0
        a["bytes_out"] += e.bytes_out or 0
    hosts = [{"host": h, "port": p, **v} for (h, p), v in agg.items()]
    summary = {
        "records": len(events),
        "proc_exec": sum(1 for e in events if e.event_type == "proc.exec"),
        "file_write": sum(1 for e in events if e.event_type == "file.write"),
        "file_delete": sum(1 for e in events if e.event_type == "file.delete"),
        "tool_call": sum(1 for e in events if e.event_type == "tool.call"),
        "tool_deny": sum(1 for e in events if e.event_type == "tool.call" and e.decision == "deny"),
        "emit": sum(1 for e in events if e.layer == "emit"),
        "net_block": sum(1 for e in events if e.event_type == "net.connect" and e.decision == "deny"),
    }
    return {"session_id": session_id, "hosts": hosts, "summary": summary}


@router.get("/{session_id}/export")
def session_export(session_id: str, format: str = "json", user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _get_session(db, user, session_id)
    events = s.events
    if format == "csv":
        import csv, io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["seq", "ts", "type", "layer", "decision", "host", "port", "reason"])
        for e in events:
            w.writerow([e.seq, e.ts, e.event_type, e.layer, e.decision, e.host, e.port, e.reason])
        return Response(content=buf.getvalue(), media_type="text/csv",
                       headers={"Content-Disposition": f'attachment; filename="{session_id}.csv"'})
    import json
    data = [{"seq": e.seq, "ts": str(e.ts), "type": e.event_type, "layer": e.layer,
             "decision": e.decision, "host": e.host, "port": e.port, "reason": e.reason,
             "data": e.data} for e in events]
    content = json.dumps(data, indent=2, default=str)
    return Response(content=content, media_type="application/json",
                   headers={"Content-Disposition": f'attachment; filename="{session_id}.json"'})