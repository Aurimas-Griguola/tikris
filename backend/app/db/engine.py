"""Async SQLAlchemy 2.0 engine setup for SQLite (WAL) and PostgreSQL."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Connection, event, text
from sqlalchemy.engine.url import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db.models import Base

_SQLITE_MIGRATION_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("scans", "session_id", "ALTER TABLE scans ADD COLUMN session_id VARCHAR(128)"),
    (
        "scans",
        "share_token_hash",
        "ALTER TABLE scans ADD COLUMN share_token_hash VARCHAR(64)",
    ),
    (
        "scans",
        "business_impact_lt",
        "ALTER TABLE scans ADD COLUMN business_impact_lt TEXT NOT NULL DEFAULT ''",
    ),
    (
        "scans",
        "business_impact_en",
        "ALTER TABLE scans ADD COLUMN business_impact_en TEXT NOT NULL DEFAULT ''",
    ),
    (
        "domain_verifications",
        "scope_key",
        "ALTER TABLE domain_verifications ADD COLUMN scope_key VARCHAR(512) NOT NULL DEFAULT ''",
    ),
)

_SQLITE_MIGRATION_INDEXES: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS ix_scans_session_id ON scans (session_id)",
    "CREATE INDEX IF NOT EXISTS ix_scans_share_token_hash ON scans (share_token_hash)",
    (
        "CREATE INDEX IF NOT EXISTS ix_domain_verifications_scope_key "
        "ON domain_verifications (scope_key)"
    ),
)


def ensure_sqlite_parent_dir(database_url: str) -> None:
    """Create parent directory for file-backed SQLite databases automatically."""
    url = make_url(database_url)
    if not url.drivername.startswith("sqlite"):
        return
    if not url.database or url.database == ":memory:":
        return
    db_path = Path(url.database)
    if db_path.parent and str(db_path.parent) not in ("", "."):
        db_path.parent.mkdir(parents=True, exist_ok=True)


def create_engine_and_sessionmaker(
    database_url: str,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Build an AsyncEngine and async_sessionmaker supporting SQLite and PostgreSQL."""
    ensure_sqlite_parent_dir(database_url)
    url = make_url(database_url)
    is_sqlite = url.drivername.startswith("sqlite")

    engine_kwargs: dict[str, Any] = {"future": True}
    if not is_sqlite:
        engine_kwargs["pool_pre_ping"] = True

    engine = create_async_engine(database_url, **engine_kwargs)

    if is_sqlite:

        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA busy_timeout=5000;")
                cursor.execute("PRAGMA foreign_keys=ON;")
            finally:
                cursor.close()

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, session_factory


def _ensure_sqlite_p0_columns(sync_conn: Connection) -> None:
    """Upgrade legacy local SQLite DB files in-place by adding missing P0 columns/indexes."""
    if sync_conn.dialect.name != "sqlite":
        return

    existing_columns: dict[str, set[str]] = {}
    for table_name in ("scans", "domain_verifications"):
        rows = sync_conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
        existing_columns[table_name] = {str(row[1]) for row in rows}

    added_scope_key = False
    for table_name, col_name, alter_ddl in _SQLITE_MIGRATION_COLUMNS:
        if table_name in existing_columns and col_name not in existing_columns[table_name]:
            sync_conn.execute(text(alter_ddl))
            existing_columns[table_name].add(col_name)
            if table_name == "domain_verifications" and col_name == "scope_key":
                added_scope_key = True

    if added_scope_key:
        # Backfill domain-wide proof rows only; legacy webhook_header rows stay unbound.
        sync_conn.execute(
            text(
                "UPDATE domain_verifications SET scope_key = domain "
                "WHERE scope_key = '' AND method IN ('dns_txt', 'well_known', 'meta_tag')"
            )
        )

    for index_ddl in _SQLITE_MIGRATION_INDEXES:
        sync_conn.execute(text(index_ddl))


async def init_db(engine: AsyncEngine) -> None:
    """Create all tables if not yet present and upgrade existing SQLite dev DBs in-place."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_ensure_sqlite_p0_columns)
