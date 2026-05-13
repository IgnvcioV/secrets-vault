"""User model with RBAC role and active flag."""

from __future__ import annotations

import enum
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Enum, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base


class UserRole(str, enum.Enum):
    """Access roles ordered by privilege level."""

    admin = "admin"
    writer = "writer"
    reader = "reader"


def _utcnow() -> datetime:
    return datetime.now(UTC)


class User(Base):
    """Application user with hashed password and role-based access.

    Attributes
    ----------
    email:
        Unique email address used as the login identifier.
    password_hash:
        Argon2 / bcrypt hash of the user's password — never stored in plain text.
    role:
        RBAC role. ``admin`` > ``writer`` > ``reader``.
    is_active:
        When ``False`` the user cannot authenticate.
    """

    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(1024), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, name="user_role"), nullable=False, default=UserRole.reader
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    secrets: Mapped[list[Secret]] = relationship(  # type: ignore[name-defined]
        "Secret", back_populates="created_by", foreign_keys="Secret.created_by_id"
    )
    api_keys: Mapped[list[ApiKey]] = relationship(  # type: ignore[name-defined]
        "ApiKey", back_populates="user"
    )

    def __repr__(self) -> str:
        return f"<User id={self.id!s:.8} email={self.email!r} role={self.role.value}>"


# Forward-ref imports (avoid circular at module level)
from .api_key import ApiKey  # noqa: E402
from .secret import Secret  # noqa: E402
