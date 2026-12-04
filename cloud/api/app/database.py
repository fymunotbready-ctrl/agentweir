"""Database connection and session management."""
from typing import Optional
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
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


def ensure_schema(bind: Optional[Engine] = None) -> None:
    """Create missing tables, then add columns the models declare but a table lacks.

    The schema is built with `create_all`, which never alters a table that
    already exists, so adding a model column would otherwise break every
    existing database (including the reused SQLite file the tests run on).
    Startup calls this to keep old databases readable.

    Additive only, and only for columns that are nullable or have a default:
    dropping, renaming, retyping or backfilling a column still needs a manual
    migration. Additive changes are safe to re-run.
    """
    target = bind or engine
    Base.metadata.create_all(bind=target)
    insp = inspect(target)
    for table in Base.metadata.sorted_tables:
        if not insp.has_table(table.name):
            continue
        present = {col["name"] for col in insp.get_columns(table.name)}
        for column in table.columns:
            if column.name in present:
                continue
            ddl = CreateColumn(column).compile(dialect=target.dialect)
            with target.begin() as conn:
                conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN {ddl}'))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
