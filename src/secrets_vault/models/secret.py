"""Secret and SecretVersion models.

A :class:`Secret` is the named entry visible to users.  The actual encrypted
value lives in :class:`SecretVersion`.  Every ``update`` / ``rotate``
operation creates a new version row and bumps ``current_version``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Secret(Base):
    """Metadata for a named secret.

    The encrypted value is stored in :class:`SecretVersion`.

    Attributes
    ----------
    name:
        Unique human-readable identifier (e.g. ``DATABASE_PASSWORD``).
    description:
        Optional plain-text note visible to readers.
    current_version:
        The active version number (FK resolved via relationship).
    created_by_id:
        UUID of the :class:`~secrets_vault.models.user.User` who created it.
    is_deleted:
        Soft-delete flag.  Admin-only hard purge is not exposed by default.
    """

    __tablename__ = "secrets"

    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    current_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    is_deleted: Mapped[bool] = mapped_column(nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    created_by: Mapped[User] = relationship(  # type: ignore[name-defined]
        "User", back_populates="secrets", foreign_keys=[created_by_id]
    )
    versions: Mapped[list[SecretVersion]] = relationship(
        "SecretVersion", back_populates="secret", order_by="SecretVersion.version"
    )

    def __repr__(self) -> str:
        return f"<Secret name={self.name!r} v={self.current_version}>"


class SecretVersion(Base):
    """Immutable versioned ciphertext for a :class:`Secret`.

    Attributes
    ----------
    secret_id:
        Parent secret.
    version:
        Monotonically increasing integer starting at 1.
    ciphertext:
        AES-256-GCM envelope bytes produced by :func:`~secrets_vault.core.crypto.encrypt`.
    created_by_id:
        UUID of the :class:`~secrets_vault.models.user.User` who wrote this version.
    """

    __tablename__ = "secret_versions"
    __table_args__ = (UniqueConstraint("secret_id", "version", name="uq_secret_version"),)

    secret_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("secrets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )

    # Relationships
    secret: Mapped[Secret] = relationship("Secret", back_populates="versions")
    created_by: Mapped[User] = relationship(  # type: ignore[name-defined]
        "User", foreign_keys=[created_by_id]
    )

    def __repr__(self) -> str:
        return f"<SecretVersion secret_id={self.secret_id!s:.8} v={self.version}>"


from .user import User  # noqa: E402
