"""
db/session.py
-------------
SQLAlchemy engine/session management + LangGraph checkpointer factory.

Supports:
- PostgreSQL (`postgresql+psycopg://...`) with pgvector extension setup and
  `PostgresSaver` checkpointing.
- SQLite (`sqlite:///...` or `sqlite:///:memory:`) with `SqliteSaver` /
  `MemorySaver` for local development and automated tests.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import os
import sqlite3
from typing import Any, Iterator, Optional

from langgraph.checkpoint.memory import MemorySaver
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from db.models import Base

DEFAULT_DATABASE_URL = "sqlite:///./incident_response.db"


class DatabaseManager:
    """Manages SQLAlchemy engine, transactions, schema setup, and LangGraph checkpointer."""

    def __init__(self, database_url: Optional[str] = None) -> None:
        self.database_url = database_url or os.environ.get("DATABASE_URL") or DEFAULT_DATABASE_URL
        self.is_postgres = self.database_url.startswith("postgresql")
        self.is_sqlite = self.database_url.startswith("sqlite")
        self.is_memory = self.database_url.endswith(":memory:")

        engine_kwargs: dict[str, Any] = {"future": True}
        if self.is_sqlite:
            engine_kwargs["connect_args"] = {"check_same_thread": False}
            if self.is_memory:
                engine_kwargs["poolclass"] = StaticPool
        else:
            engine_kwargs["pool_pre_ping"] = True

        self.engine: Engine = create_engine(self.database_url, **engine_kwargs)
        self.SessionLocal = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        self._sqlite_conn: Optional[sqlite3.Connection] = None
        self._pg_pool: Any = None

    def init_db(self) -> None:
        if self.is_postgres:
            with self.engine.begin() as conn:
                conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        Base.metadata.create_all(bind=self.engine)
        if self.is_postgres:
            # Optional pgvector native column alongside embedding_json for SQL similarity queries.
            with self.engine.begin() as conn:
                conn.execute(
                    text("ALTER TABLE episodic_memories ADD COLUMN IF NOT EXISTS embedding vector(64)")
                )
                conn.execute(
                    text("ALTER TABLE runbooks ADD COLUMN IF NOT EXISTS embedding vector(64)")
                )
                conn.execute(
                    text("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS parent_incident_id VARCHAR(64)")
                )
                conn.execute(
                    text("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS correlation_group_id VARCHAR(64)")
                )
                conn.execute(
                    text("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS correlation_reason TEXT")
                )
        elif self.is_sqlite:
            with self.engine.begin() as conn:
                cols = {row[1] for row in conn.execute(text("PRAGMA table_info(incidents)")).fetchall()}
                if "parent_incident_id" not in cols:
                    conn.execute(text("ALTER TABLE incidents ADD COLUMN parent_incident_id VARCHAR(64)"))
                if "correlation_group_id" not in cols:
                    conn.execute(text("ALTER TABLE incidents ADD COLUMN correlation_group_id VARCHAR(64)"))
                if "correlation_reason" not in cols:
                    conn.execute(text("ALTER TABLE incidents ADD COLUMN correlation_reason TEXT"))

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        session = self.SessionLocal()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def health_check(self) -> dict[str, Any]:
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return {"status": "ok", "dialect": self.engine.dialect.name}
        except Exception as exc:
            return {"status": "error", "dialect": self.engine.dialect.name, "error": str(exc)}

    def create_checkpointer(self) -> Any:
        """
        Return a persistent LangGraph checkpointer matching the configured database:
        - PostgreSQL -> `PostgresSaver`
        - SQLite file -> `SqliteSaver`
        - In-memory SQLite -> `MemorySaver`
        """
        if self.is_postgres:
            from langgraph.checkpoint.postgres import PostgresSaver
            from psycopg_pool import ConnectionPool

            class SafePostgresSaver(PostgresSaver):
                """
                PostgresSaver wrapper that losslessly encodes `pending_sends` (containing
                LangGraph `Send` objects) with `self.serde` before `Jsonb(...)` dumping.
                """

                def put(self, config, checkpoint, metadata, new_versions):  # type: ignore[override]
                    safe_cp = dict(checkpoint)
                    pending = safe_cp.get("pending_sends")
                    if pending:
                        typ, blob = self.serde.dumps_typed(pending)
                        safe_cp["pending_sends"] = {
                            "__serde__": [typ, base64.b64encode(blob).decode("ascii")]
                        }
                    return super().put(config, safe_cp, metadata, new_versions)  # type: ignore[arg-type]

                def _load_checkpoint_tuple(self, value):  # type: ignore[override]
                    tup = super()._load_checkpoint_tuple(value)
                    ps = tup.checkpoint.get("pending_sends")
                    if isinstance(ps, dict) and "__serde__" in ps:
                        typ, b64 = ps["__serde__"]
                        tup.checkpoint["pending_sends"] = self.serde.loads_typed(
                            (typ, base64.b64decode(b64))
                        )
                    return tup

            pg_conninfo = self.database_url.replace("postgresql+psycopg://", "postgresql://")
            self._pg_pool = ConnectionPool(conninfo=pg_conninfo, max_size=10, kwargs={"autocommit": True})
            saver = SafePostgresSaver(self._pg_pool)
            saver.setup()
            return saver

        if self.is_sqlite and not self.is_memory:
            from langgraph.checkpoint.sqlite import SqliteSaver

            db_path = self.database_url.replace("sqlite:///", "", 1)
            self._sqlite_conn = sqlite3.connect(db_path, check_same_thread=False)
            saver = SqliteSaver(self._sqlite_conn)
            saver.setup()
            return saver

        return MemorySaver()

    def close(self) -> None:
        if self._sqlite_conn is not None:
            self._sqlite_conn.close()
            self._sqlite_conn = None
        if self._pg_pool is not None:
            self._pg_pool.close()
            self._pg_pool = None
        self.engine.dispose()
