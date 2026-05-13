"""FastAPI dependency functions.

Provides reusable dependencies for:
- Database session injection
- Settings injection
- JWT and API-key authentication
- Role enforcement shortcuts
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from secrets_vault.config import Settings, get_settings
from secrets_vault.core.audit_service import AuditService
from secrets_vault.core.auth import decode_access_token, verify_api_key
from secrets_vault.core.secrets_service import SecretsService
from secrets_vault.db.session import get_session
from secrets_vault.models.api_key import ApiKey
from secrets_vault.models.user import User, UserRole

logger = logging.getLogger(__name__)

_bearer_scheme = HTTPBearer(auto_error=False)

# ---------------------------------------------------------------------------
# Type aliases for cleaner signatures
# ---------------------------------------------------------------------------

DBSession = Annotated[Session, Depends(get_session)]
AppSettings = Annotated[Settings, Depends(get_settings)]


# ---------------------------------------------------------------------------
# Auth resolution
# ---------------------------------------------------------------------------


def _resolve_bearer(token: str, session: Session, settings: Settings) -> User:
    """Decode a JWT Bearer token and return the corresponding User."""
    try:
        payload = decode_access_token(
            token,
            secret_key=settings.jwt_secret_key.get_secret_value(),
            algorithm=settings.jwt_algorithm,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token."
        ) from exc

    try:
        user_id = uuid.UUID(payload.sub)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject."
        ) from exc

    user = session.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
        )
    return user


def _resolve_api_key(raw_key: str, session: Session) -> User:
    """Validate an API key header and return the owning User."""
    if not raw_key.startswith("sv_") or len(raw_key) < 12:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key format."
        )

    prefix = raw_key.split("_")[1] if len(raw_key.split("_")) >= 2 else ""
    stmt = select(ApiKey).where(ApiKey.prefix == prefix, ApiKey.is_revoked.is_(False))
    candidates = list(session.scalars(stmt).all())

    for candidate in candidates:
        if not candidate.is_valid:
            continue
        if verify_api_key(raw_key, candidate.key_hash):
            # Update last_used_at without triggering audit (low overhead)
            from datetime import datetime

            candidate.last_used_at = datetime.now(UTC)
            user = session.get(User, candidate.user_id)
            if user and user.is_active:
                return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key."
    )


def get_current_user(
    session: DBSession,
    settings: AppSettings,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)] = None,
    x_api_key: Annotated[str | None, Header()] = None,
) -> User:
    """Resolve the current user from Bearer JWT or X-Api-Key header.

    Raises HTTP 401 if neither credential is provided or both are invalid.
    """
    if credentials is not None:
        return _resolve_bearer(credentials.credentials, session, settings)
    if x_api_key is not None:
        return _resolve_api_key(x_api_key, session)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated.",
        headers={"WWW-Authenticate": "Bearer"},
    )


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_admin(current_user: CurrentUser) -> User:
    """Dependency: raises 403 if the user is not an admin."""
    if current_user.role != UserRole.admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required.")
    return current_user


def require_writer(current_user: CurrentUser) -> User:
    """Dependency: raises 403 if the user cannot write (writer or admin)."""
    if current_user.role not in (UserRole.admin, UserRole.writer):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Writer role required.")
    return current_user


AdminUser = Annotated[User, Depends(require_admin)]
WriterUser = Annotated[User, Depends(require_writer)]


# ---------------------------------------------------------------------------
# Service factories
# ---------------------------------------------------------------------------


def get_audit_service(session: DBSession) -> AuditService:
    """Create an :class:`~secrets_vault.core.audit_service.AuditService` for the current session."""
    return AuditService(session)


def get_secrets_service(
    session: DBSession,
    settings: AppSettings,
) -> SecretsService:
    """Create a :class:`~secrets_vault.core.secrets_service.SecretsService`."""
    return SecretsService(
        session=session,
        master_key=settings.vault_master_key.get_secret_value(),
        kdf_salt=settings.vault_kdf_salt,
        audit=AuditService(session),
    )


AuditSvc = Annotated[AuditService, Depends(get_audit_service)]
SecretsSvc = Annotated[SecretsService, Depends(get_secrets_service)]
