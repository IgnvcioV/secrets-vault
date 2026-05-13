"""SQLAlchemy engine + session factory.

We use the **sync** SQLAlchemy API throughout (not async) for simplicity.
The project is IO-bound only during DB calls, and Uvicorn workers can handle
concurrency without ``asyncio`` complexity.  Switch to ``AsyncEngine`` +
``AsyncSession`` if the project evolves into a high-throughput service.
"""

from __future__ import annotations

import logging
from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from secrets_vault.config import get_settings

logger = logging.getLogger(__name__)


def _make_engine(url: str | None = None) -> Any:
    settings = get_settings()
    db_url = url or settings.database_url

    connect_args: dict[str, Any] = {}
    # For SQLite (used in tests) we need check_same_thread=False
    if db_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    return create_engine(
        db_url,
        connect_args=connect_args,
        pool_pre_ping=True,  # detect stale connections
        echo=settings.app_debug,
    )


engine = _make_engine()

AsyncSessionLocal = sessionmaker(  # type: ignore[call-overload]
    autocommit=False, autoflush=False, bind=engine, class_=Session
)


def get_session() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a DB session per request.

    The session is committed on success and rolled back on any exception.
    """
    session: Session = AsyncSessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def create_all_tables() -> None:
    """Create all tables directly (used in tests with SQLite in-memory).

    In production use Alembic migrations instead.
    """
    from secrets_vault.models import Base  # local import to avoid circular deps

    Base.metadata.create_all(bind=engine)


def drop_all_tables() -> None:
    """Drop all tables — test teardown only."""
    from secrets_vault.models import Base

    Base.metadata.drop_all(bind=engine)
