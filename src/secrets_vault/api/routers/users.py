"""User management endpoints (admin only)."""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from secrets_vault.api.deps import AdminUser, AuditSvc, DBSession
from secrets_vault.api.schemas import UserCreateRequest, UserResponse, UserUpdateRequest
from secrets_vault.core.auth import hash_password
from secrets_vault.models.audit import ActorType, AuditAction
from secrets_vault.models.user import User

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/users", tags=["users"])


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreateRequest,
    current_user: AdminUser,
    session: DBSession,
    audit: AuditSvc,
) -> UserResponse:
    """Create a new user (admin only)."""
    existing = session.scalars(select(User).where(User.email == body.email)).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists.",
        )

    user = User(
        email=body.email,
        password_hash=hash_password(body.password),
        role=body.role,
    )
    session.add(user)
    session.flush()

    audit.log_event(
        action=AuditAction.user_create,
        actor_id=current_user.id,
        actor_type=ActorType.user,
        resource_type="user",
        resource_id=str(user.id),
        email=body.email,
        role=body.role.value,
    )

    return UserResponse.model_validate(user)


@router.get("", response_model=list[UserResponse])
def list_users(
    current_user: AdminUser,
    session: DBSession,
) -> list[UserResponse]:
    """List all users (admin only)."""
    users = list(session.scalars(select(User).order_by(User.created_at)).all())
    return [UserResponse.model_validate(u) for u in users]


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: uuid.UUID,
    body: UserUpdateRequest,
    current_user: AdminUser,
    session: DBSession,
    audit: AuditSvc,
) -> UserResponse:
    """Update a user's role or active status (admin only)."""
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    changes: dict[str, object] = {}
    if body.role is not None:
        changes["role"] = body.role.value
        user.role = body.role
    if body.is_active is not None:
        changes["is_active"] = body.is_active
        user.is_active = body.is_active

    audit.log_event(
        action=AuditAction.user_update,
        actor_id=current_user.id,
        actor_type=ActorType.user,
        resource_type="user",
        resource_id=str(user_id),
        **changes,
    )

    return UserResponse.model_validate(user)
