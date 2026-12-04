"""Upload-time verification of the audit hash chain.

The agent hashes each record body and links records through `prev`. The server
must recompute that itself; otherwise a client can edit an event and have the
session reported as chain-valid.
"""
import hashlib
import io
import json
import os
import uuid
from typing import Optional

import pytest

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_smoke.db")
os.environ.setdefault("SECRET_KEY", "test-secret")

from fastapi.testclient import TestClient
from app.main import app
from app.database import ensure_schema

ensure_schema()
client = TestClient(app)

GENESIS = "0" * 64


def _token() -> str:
    from app.database import SessionLocal
    from app.models import User
    from app.auth import create_access_token
    db = SessionLocal()
    gid = str(uuid.uuid4())
    u = User(github_id=gid, email=f"{gid}@test.com", name="Chain")
    db.add(u)
    db.commit()
    db.refresh(u)
    tok = create_access_token(u.id)
    db.close()
    return tok


def _seal(fields: str) -> tuple[str, str]:
    """Seal one record: returns (line, hash), where fields ends in a comma."""
    digest = hashlib.sha256((fields[:-1] + "}").encode()).hexdigest()
    return f'{fields}"hash":"{digest}"}}', digest


def _chain(records: list[dict]) -> list[str]:
    """Build a log the way agentweir writes it: canonical body + chained hash."""
    lines: list[str] = []
    prev = GENESIS
    for i, rec in enumerate(records, start=1):
        body = json.dumps({"v": 2, "seq": i, **rec, "prev": prev}, separators=(",", ":"))
        line, prev = _seal(body[:-1] + ",")
        lines.append(line)
    return lines


def _upload(token: str, lines: list[str], checkpoint: Optional[str] = None) -> dict:
    files = {
        "file": ("log.jsonl", io.BytesIO(("\n".join(lines) + "\n").encode()), "application/json")
    }
    if checkpoint is not None:
        files["checkpoint"] = (
            "log.jsonl.checkpoint",
            io.BytesIO(checkpoint.encode()),
            "application/json",
        )
    r = client.post(
        "/api/v1/sessions/upload",
        headers={"Authorization": f"Bearer {token}"},
        files=files,
        data={"name": "chain"},
    )
    assert r.status_code == 200, r.text
    return r.json()


def _checkpoint(lines: list[str]) -> str:
    """The checkpoint `agentweir checkpoint` would write for this log."""
    tag = ',"hash":"'
    last = lines[-1]
    pos = last.rfind(tag)
    record = json.loads(last[:pos] + "}")
    return json.dumps(
        {
            "v": 1,
            "seq": record["seq"],
            "count": len(lines),
            "last": last[pos + len(tag):][:64],
            "ts": "2026-12-04T00:00:00Z",
        }
    )


def test_valid_chain_is_accepted():
    lines = _chain([
        {"type": "net.connect", "decision": "deny", "host": "evil.com", "port": 443},
        {"type": "proc.exec", "decision": "allow"},
        {"type": "file.write", "decision": "allow"},
    ])
    body = _upload(_token(), lines)
    assert body["events_ingested"] == 3
    assert body["hash_chain_valid"] is True


def test_rewritten_event_with_stale_hash_is_rejected():
    """The attack this guards: flip a denial to an allow, leave links intact."""
    lines = _chain([
        {"type": "net.connect", "decision": "deny", "host": "evil.com", "port": 443},
        {"type": "proc.exec", "decision": "allow"},
    ])
    lines[0] = lines[0].replace('"decision":"deny"', '"decision":"allow"')
    body = _upload(_token(), lines)
    assert body["hash_chain_valid"] is False


def test_rewritten_event_with_rehashed_record_but_stale_link_is_rejected():
    """Editing one record and re-sealing only it breaks the next `prev`."""
    lines = _chain([
        {"type": "net.connect", "decision": "deny", "host": "evil.com"},
        {"type": "proc.exec", "decision": "allow"},
    ])
    first = json.loads(lines[0][: lines[0].rfind(',"hash":"')] + "}")
    first["decision"] = "allow"
    first.pop("hash", None)
    resealed, _ = _seal(json.dumps(first, separators=(",", ":"))[:-1] + ",")
    lines[0] = resealed
    assert _upload(_token(), lines)["hash_chain_valid"] is False


def test_removed_record_is_rejected():
    lines = _chain([
        {"type": "net.connect", "decision": "deny"},
        {"type": "proc.exec", "decision": "deny"},
        {"type": "file.write", "decision": "deny"},
    ])
    del lines[1]
    assert _upload(_token(), lines)["hash_chain_valid"] is False


def test_placeholder_hashes_are_rejected():
    lines = ['{"v":2,"seq":1,"type":"proc.exec","hash":"h1"}']
    assert _upload(_token(), lines)["hash_chain_valid"] is False


def test_unhashed_log_is_not_reported_as_valid():
    lines = ['{"v":2,"seq":1,"type":"proc.exec"}']
    assert _upload(_token(), lines)["hash_chain_valid"] is False


def test_rotated_log_anchors_on_first_visible_record():
    """A rotated segment may start above seq 1; its own hash still counts."""
    lines = _chain([
        {"type": "net.connect", "decision": "deny"},
        {"type": "proc.exec", "decision": "allow"},
    ])[1:]
    assert _upload(_token(), lines)["hash_chain_valid"] is True


def test_fully_rehashed_chain_is_accepted_without_a_checkpoint():
    """Documented limit: re-deriving every hash is only caught by a signed
    checkpoint (docs/log-threat-model.md), not by chain verification alone."""
    lines = _chain([
        {"type": "net.connect", "decision": "deny", "host": "evil.com"},
        {"type": "proc.exec", "decision": "allow"},
    ])
    records = [json.loads(line[: line.rfind(',"hash":"')] + "}") for line in lines]
    records[0]["decision"] = "allow"
    assert _upload(_token(), _chain(records))["hash_chain_valid"] is True


def test_upload_without_a_checkpoint_reports_no_verdict():
    lines = _chain([{"type": "proc.exec", "decision": "allow"}])
    assert _upload(_token(), lines)["checkpoint_valid"] is None


def test_matching_checkpoint_is_accepted():
    lines = _chain([
        {"type": "net.connect", "decision": "deny", "host": "evil.com"},
        {"type": "proc.exec", "decision": "allow"},
        {"type": "file.write", "decision": "allow"},
    ])
    body = _upload(_token(), lines, _checkpoint(lines))
    assert body["hash_chain_valid"] is True
    assert body["checkpoint_valid"] is True


def test_fully_rehashed_chain_is_caught_by_the_checkpoint():
    """The rewrite chain verification alone cannot see: every hash re-derived.

    The checkpoint was written before the rewrite, so the record it names no
    longer has that hash even though the uploaded chain is internally coherent.
    """
    original = _chain([
        {"type": "net.connect", "decision": "deny", "host": "evil.com"},
        {"type": "proc.exec", "decision": "allow"},
    ])
    checkpoint = _checkpoint(original)
    records = [json.loads(line[: line.rfind(',"hash":"')] + "}") for line in original]
    records[0]["decision"] = "allow"
    body = _upload(_token(), _chain(records), checkpoint)
    assert body["hash_chain_valid"] is True
    assert body["checkpoint_valid"] is False


def test_checkpoint_ahead_of_a_truncated_log_is_rejected():
    lines = _chain([
        {"type": "net.connect", "decision": "deny"},
        {"type": "proc.exec", "decision": "deny"},
        {"type": "file.write", "decision": "deny"},
    ])
    body = _upload(_token(), lines[:2], _checkpoint(lines))
    assert body["hash_chain_valid"] is True
    assert body["checkpoint_valid"] is False


def test_older_checkpoint_still_matches_after_append():
    lines = _chain([
        {"type": "net.connect", "decision": "deny"},
        {"type": "proc.exec", "decision": "allow"},
    ])
    body = _upload(_token(), lines, _checkpoint(lines[:1]))
    assert body["checkpoint_valid"] is True


def test_checkpoint_verdict_is_persisted_on_the_session():
    """The verdict outlives the upload response: the session page reads it back."""
    lines = _chain([
        {"type": "net.connect", "decision": "deny", "host": "evil.com"},
        {"type": "proc.exec", "decision": "allow"},
    ])
    token = _token()
    body = _upload(token, lines, _checkpoint(lines))
    r = client.get(
        f"/api/v1/sessions/{body['session_id']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["checkpoint_valid"] is True


def test_failed_checkpoint_verdict_is_persisted_on_the_session():
    lines = _chain([{"type": "proc.exec", "decision": "allow"}])
    token = _token()
    body = _upload(token, lines, "not json")
    r = client.get(
        f"/api/v1/sessions/{body['session_id']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.json()["checkpoint_valid"] is False


def test_session_without_a_checkpoint_has_no_persisted_verdict():
    lines = _chain([{"type": "proc.exec", "decision": "allow"}])
    token = _token()
    body = _upload(token, lines)
    r = client.get(
        f"/api/v1/sessions/{body['session_id']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.json()["checkpoint_valid"] is None


def test_ensure_schema_adds_the_checkpoint_column_to_an_old_database(tmp_path):
    """Existing databases are upgraded in place, since create_all never alters."""
    from sqlalchemy import create_engine, inspect, text

    old = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with old.begin() as conn:
        conn.execute(text(
            "CREATE TABLE sessions (id VARCHAR PRIMARY KEY, user_id VARCHAR NOT NULL, "
            "event_count INTEGER, hash_chain_valid BOOLEAN)"
        ))
    assert "checkpoint_valid" not in {c["name"] for c in inspect(old).get_columns("sessions")}
    ensure_schema(old)
    assert "checkpoint_valid" in {c["name"] for c in inspect(old).get_columns("sessions")}
    ensure_schema(old)  # re-running is a no-op


def test_ensure_schema_survives_workers_starting_at_once(tmp_path):
    """Two API workers booting together must not crash on the same ALTER TABLE.

    Each worker runs the schema sync against a database that predates the
    checkpoint column, so every one of them tries to add it (and the missing
    tables) at the same time.
    """
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from sqlalchemy import create_engine, inspect, text

    url = f"sqlite:///{tmp_path / 'race.db'}"
    workers = [
        create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})
        for _ in range(8)
    ]
    with workers[0].begin() as conn:
        conn.execute(text(
            "CREATE TABLE sessions (id VARCHAR PRIMARY KEY, user_id VARCHAR NOT NULL, "
            "event_count INTEGER, hash_chain_valid BOOLEAN)"
        ))
    barrier = threading.Barrier(len(workers))

    def boot(worker):
        barrier.wait()
        ensure_schema(worker)

    with ThreadPoolExecutor(max_workers=len(workers)) as pool:
        list(pool.map(boot, workers))  # raises if any worker crashed

    assert "checkpoint_valid" in {c["name"] for c in inspect(workers[0]).get_columns("sessions")}


def test_non_nullable_column_without_a_default_is_refused(tmp_path):
    """Adding such a column to a non-empty table cannot work; say so clearly."""
    from sqlalchemy import create_engine, text

    old = create_engine(f"sqlite:///{tmp_path / 'required.db'}")
    with old.begin() as conn:
        conn.execute(text("CREATE TABLE sessions (id VARCHAR PRIMARY KEY)"))
    with pytest.raises(RuntimeError, match="sessions.user_id"):
        ensure_schema(old)


def test_malformed_checkpoint_is_rejected():
    lines = _chain([{"type": "proc.exec", "decision": "allow"}])
    for bad in [
        "not json",
        '{"v":1,"seq":1}',
        '{"v":2,"seq":1,"count":1,"last":"' + "0" * 64 + '","ts":"t"}',
        '{"v":1,"seq":1,"count":1,"last":"zz","ts":"t"}',
    ]:
        assert _upload(_token(), lines, bad)["checkpoint_valid"] is False
