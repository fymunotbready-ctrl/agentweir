"""Database connection and session management."""
import time
from typing import Optional
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from sqlalchemy.schema import CreateColumn
from app.config import settings

connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}
engine = create_engine(settings.DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


STARTUP_ATTEMPTS = 5
STARTUP_BACKOFF_SECONDS = 0.2

# Errors that mean another worker got there first, or that the database is busy
# with it, rather than that the schema change itself is wrong.
STARTUP_RACE_MARKERS = (
    "already exists",
    "duplicate column",
    "locked",
    "busy",
    "deadlock",
    "concurrently",
)
_STARTUP_RACE_SQLSTATES = {"40001", "40P01", "55P03"}  # serialization, deadlock, lock unavailable


def _is_startup_race(exc: DBAPIError) -> bool:
    """True when the failure is a concurrent worker, not a broken schema change."""
    orig = getattr(exc, "orig", exc)
    message = str(orig).lower()
    if any(marker in message for marker in STARTUP_RACE_MARKERS):
        return True
    return getattr(orig, "sqlstate", None) in _STARTUP_RACE_SQLSTATES


def _sync_schema(target: Engine) -> None:
    """One attempt at the additive schema sync (see `ensure_schema`)."""
    Base.metadata.create_all(bind=target)
    for table in Base.metadata.sorted_tables:
        insp = inspect(target)
        if not insp.has_table(table.name):
            continue
        present = {col["name"] for col in insp.get_columns(table.name)}
        for column in table.columns:
            if column.name in present:
                continue
            if not column.nullable and column.server_default is None:
                raise RuntimeError(
                    f"cannot add required column {table.name}.{column.name} to an existing "
                    "table: give it a server_default, or add it with a manual migration"
                )
            ddl = CreateColumn(column).compile(dialect=target.dialect)
            with target.begin() as conn:
                conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN {ddl}'))
            present.add(column.name)


def ensure_schema(bind: Optional[Engine] = None) -> None:
    """Create missing tables, then add columns the models declare but a table lacks.

    The schema is built with `create_all`, which never alters a table that
    already exists, so adding a model column would otherwise break every
    existing database (including the reused SQLite file the tests run on).
    Startup calls this to keep old databases readable.

    Several API workers may run this at once. They race harmlessly: the loser
    of a table or column creation sees "already exists" (or a transient lock),
    so the whole sync is retried and the next attempt finds the work done. A
    failure that is not such a race still raises immediately.

    Additive only, and only for columns that are nullable or have a server-side
    default: dropping, renaming, retyping or backfilling a column still needs a
    manual migration. Indexes and constraints declared on an existing table are
    not added either, because `create_all` skips a table that already exists.
    Additive changes are safe to re-run.
    """
    target = bind or engine
    for attempt in range(1, STARTUP_ATTEMPTS + 1):
        try:
            _sync_schema(target)
            return
        except (OperationalError, ProgrammingError) as exc:
            if attempt == STARTUP_ATTEMPTS or not _is_startup_race(exc):
                raise
            time.sleep(STARTUP_BACKOFF_SECONDS * attempt)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
