"""Authentication and API-key management endpoints."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from secrets_vault.api.deps import (
    AppSettings,
    AuditSvc,
    CurrentUser,
    DBSession,
    WriterUser,
)
from secrets_vault.api.schemas import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyListItem,
    LoginRequest,
    TokenResponse,
)
from secrets_vault.core.auth import (
    create_access_token,
    generate_api_key,
    verify_password,
)
from secrets_vault.models.api_key import ApiKey
from secrets_vault.models.audit import ActorType, AuditAction
from secrets_vault.models.user import User

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse, status_code=status.HTTP_200_OK)
def login(
    body: LoginRequest,
    request: Request,
    session: DBSession,
    settings: AppSettings,
    audit: AuditSvc,
) -> TokenResponse:
    """Authenticate with email + password and receive a JWT.

    Returns HTTP 401 on any credential failure (intentionally opaque).
    """
    stmt = select(User).where(User.email == body.email, User.is_active.is_(True))
    user = session.scalars(stmt).first()

    ip = request.client.host if request.client else None

    if user is None or not verify_password(body.password, user.password_hash):
        audit.log_event(
            action=AuditAction.login_failed,
            actor_type=ActorType.system,
            resource_type="user",
            resource_id=body.email,
            ip_address=ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password.",
        )

    expire_minutes = settings.jwt_access_token_expire_minutes
    token = create_access_token(
        subject=str(user.id),
        scopes=[user.role.value],
        secret_key=settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
        expire_minutes=expire_minutes,
    )

    audit.log_event(
        action=AuditAction.login_success,
        actor_id=user.id,
        actor_type=ActorType.user,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip,
    )

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expire_minutes * 60,
    )


@router.post(
    "/api-keys",
    response_model=ApiKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_api_key(
    body: ApiKeyCreateRequest,
    current_user: WriterUser,
    session: DBSession,
    audit: AuditSvc,
) -> ApiKeyCreatedResponse:
    """Create a new API key for the authenticated user.

    The full key value is returned **once** and never stored in plain text.
    """
    full_key, prefix, key_hash = generate_api_key()

    expires_at: datetime | None = None
    if body.expires_days is not None:
        expires_at = datetime.now(UTC) + timedelta(days=body.expires_days)

    api_key = ApiKey(
        name=body.name,
        key_hash=key_hash,
        prefix=prefix,
        user_id=current_user.id,
        scopes=body.scopes,
        expires_at=expires_at,
    )
    session.add(api_key)
    session.flush()

    audit.log_event(
        action=AuditAction.api_key_create,
        actor_id=current_user.id,
        actor_type=ActorType.user,
        resource_type="api_key",
        resource_id=str(api_key.id),
        key_name=body.name,
    )

    return ApiKeyCreatedResponse(
        id=api_key.id,
        name=api_key.name,
        prefix=api_key.prefix,
        scopes=api_key.scopes,
        expires_at=api_key.expires_at,
        full_key=full_key,
    )


@router.get("/api-keys", response_model=list[ApiKeyListItem])
def list_api_keys(
    current_user: CurrentUser,
    session: DBSession,
) -> list[ApiKeyListItem]:
    """List the current user's API keys."""
    stmt = (
        select(ApiKey).where(ApiKey.user_id == current_user.id).order_by(ApiKey.created_at.desc())
    )
    keys = list(session.scalars(stmt).all())
    return [ApiKeyListItem.model_validate(k) for k in keys]


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_api_key(
    key_id: uuid.UUID,
    current_user: CurrentUser,
    session: DBSession,
    audit: AuditSvc,
) -> None:
    """Revoke an API key. Users can only revoke their own keys; admins can revoke any."""
    from secrets_vault.models.user import UserRole

    key = session.get(ApiKey, key_id)
    if key is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    if key.user_id != current_user.id and current_user.role != UserRole.admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot revoke another user's key.",
        )

    key.is_revoked = True

    audit.log_event(
        action=AuditAction.api_key_revoke,
        actor_id=current_user.id,
        actor_type=ActorType.user,
        resource_type="api_key",
        resource_id=str(key_id),
    )
