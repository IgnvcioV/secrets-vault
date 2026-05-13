"""Shared pytest fixtures for all test suites.

Uses SQLite in-memory for fast, isolated tests — no external PostgreSQL needed.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Generator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# ---------------------------------------------------------------------------
# Set required env variables BEFORE any app import so Settings validation passes
# ---------------------------------------------------------------------------
os.environ.setdefault("VAULT_MASTER_KEY", "test-master-key-that-is-long-enough-for-validation-xxx")
os.environ.setdefault("VAULT_KDF_SALT", "a" * 64)  # 32 hex bytes
os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-that-is-long-enough-for-tests-xxx")
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

from secrets_vault.api.app import create_app
from secrets_vault.config import get_settings
from secrets_vault.core.auth import create_access_token, hash_password
from secrets_vault.core.crypto import derive_key
from secrets_vault.db.session import get_session
from secrets_vault.models import Base, User, UserRole

# ---------------------------------------------------------------------------
# In-memory SQLite engine + session for tests
# ---------------------------------------------------------------------------

TEST_DB_URL = "sqlite:///:memory:"

test_engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(scope="session", autouse=True)
def _create_tables() -> None:
    """Create all tables once for the test session."""
    Base.metadata.create_all(bind=test_engine)


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide a fresh transactional session that rolls back after each test."""
    connection = test_engine.connect()
    transaction = connection.begin()
    session = TestSessionLocal(bind=connection)

    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


# ---------------------------------------------------------------------------
# FastAPI test client
# ---------------------------------------------------------------------------


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """TestClient with DB dependency overridden to use the test session."""
    app = create_app()

    def _override_session() -> Generator[Session, None, None]:
        """Yield the shared test session — always flush, rollback only on DB errors."""
        try:
            yield db_session
            db_session.flush()
        except Exception as exc:
            # Flush pending changes (e.g. audit events written before an HTTP
            # exception was raised) so they are visible to test assertions.
            from sqlalchemy.exc import SQLAlchemyError

            if isinstance(exc, SQLAlchemyError):
                db_session.rollback()
            else:
                try:
                    db_session.flush()
                except Exception:
                    db_session.rollback()
            raise

    app.dependency_overrides[get_session] = _override_session

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


# ---------------------------------------------------------------------------
# User fixtures
# ---------------------------------------------------------------------------

_SETTINGS = None


def _get_settings() -> Any:
    global _SETTINGS
    if _SETTINGS is None:
        get_settings.cache_clear()  # type: ignore[attr-defined]
        _SETTINGS = get_settings()
    return _SETTINGS


def _make_token(user_id: uuid.UUID, role: str) -> str:
    settings = _get_settings()
    return create_access_token(
        subject=str(user_id),
        scopes=[role],
        secret_key=settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
        expire_minutes=60,
    )


@pytest.fixture()
def admin_user(db_session: Session) -> User:
    user = User(
        email=f"admin-{uuid.uuid4()}@test.com",
        password_hash=hash_password("AdminPass123!"),
        role=UserRole.admin,
        is_active=True,
    )
    db_session.add(user)
    db_session.flush()
    return user


@pytest.fixture()
def writer_user(db_session: Session) -> User:
    user = User(
        email=f"writer-{uuid.uuid4()}@test.com",
        password_hash=hash_password("WriterPass123!"),
        role=UserRole.writer,
        is_active=True,
    )
    db_session.add(user)
    db_session.flush()
    return user


@pytest.fixture()
def reader_user(db_session: Session) -> User:
    user = User(
        email=f"reader-{uuid.uuid4()}@test.com",
        password_hash=hash_password("ReaderPass123!"),
        role=UserRole.reader,
        is_active=True,
    )
    db_session.add(user)
    db_session.flush()
    return user


@pytest.fixture()
def admin_token(admin_user: User) -> str:
    return _make_token(admin_user.id, "admin")


@pytest.fixture()
def writer_token(writer_user: User) -> str:
    return _make_token(writer_user.id, "writer")


@pytest.fixture()
def reader_token(reader_user: User) -> str:
    return _make_token(reader_user.id, "reader")


@pytest.fixture(scope="session")
def dek() -> bytes:
    """Fixed 32-byte DEK for deterministic crypto tests."""
    return derive_key(
        "test-master-key-that-is-long-enough-for-validation-xxx",
        bytes.fromhex("a" * 64),
    )


@pytest.fixture()
def auth_headers(admin_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture()
def writer_headers(writer_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {writer_token}"}


@pytest.fixture()
def reader_headers(reader_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {reader_token}"}
