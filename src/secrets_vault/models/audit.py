"""Immutable audit event log.

Design: append-only table — no UPDATE or DELETE is ever issued against it
by the application.  The DB user should have REVOKE UPDATE, DELETE on this
table in production for defense-in-depth.
"""

from __future__ import annotations

import enum
import uuid
from typing import Any

from sqlalchemy import JSON, Enum, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base


class ActorType(str, enum.Enum):
    """Who triggered the event."""

    user = "user"
    api_key = "api_key"
    system = "system"


class AuditAction(str, enum.Enum):
    """Canonical action codes logged to the audit trail."""

    # Secret lifecycle
    secret_create = "secret.create"
    secret_read = "secret.read"
    secret_update = "secret.update"
    secret_delete = "secret.delete"
    secret_rotate = "secret.rotate"

    # Authentication
    login_success = "login.success"
    login_failed = "login.failed"

    # API key lifecycle
    api_key_create = "api_key.create"
    api_key_revoke = "api_key.revoke"
    api_key_used = "api_key.used"

    # User management
    user_create = "user.create"
    user_update = "user.update"


class AuditEvent(Base):
    """Single immutable audit trail entry.

    Attributes
    ----------
    actor_id:
        UUID of the :class:`~secrets_vault.models.user.User` or API key.
        ``None`` for system-initiated events.
    actor_type:
        Discriminates whether ``actor_id`` refers to a user, API key, or system.
    action:
        Standardized action string from :class:`AuditAction`.
    resource_type:
        Logical resource affected (e.g. ``secret``, ``user``).
    resource_id:
        String representation of the affected resource's identifier.
    ip_address:
        Client IP (may be a proxy address).
    user_agent:
        HTTP ``User-Agent`` header value.
    metadata:
        Arbitrary JSON payload for action-specific context.
    """

    __tablename__ = "audit_events"

    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_type: Mapped[ActorType] = mapped_column(
        Enum(ActorType, name="actor_type"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    event_metadata: Mapped[dict[str, Any] | None] = mapped_column("metadata", JSON, nullable=True)

    # Relationships
    actor: Mapped[User | None] = relationship(  # type: ignore[name-defined]
        "User", foreign_keys=[actor_id]
    )

    def __repr__(self) -> str:
        return f"<AuditEvent action={self.action!r} actor={self.actor_id!s:.8}>"


from .user import User  # noqa: E402
