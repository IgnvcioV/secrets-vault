"""API key model for machine-to-machine authentication."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ApiKey(Base):
    """Machine-to-machine auth token with scope and expiry support.

    The full key is shown to the user exactly once at creation time.
    Only the Argon2 hash is persisted.

    Attributes
    ----------
    name:
        Human-readable label (e.g. ``ci-pipeline``).
    key_hash:
        Argon2id hash of the full key value.
    prefix:
        First 8 visible characters (``sv_XXXXXXXX``) used for display/lookup.
    user_id:
        Owner :class:`~secrets_vault.models.user.User`.
    scopes:
        List of permission strings (``read``, ``write``, ``admin``).
    last_used_at:
        Updated on each successful authentication; aids key hygiene audits.
    expires_at:
        Optional hard expiry.  ``None`` means no expiry.
    is_revoked:
        Once ``True`` the key is permanently invalid.
    """

    __tablename__ = "api_keys"

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(1024), nullable=False)
    prefix: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Relationships
    user: Mapped[User] = relationship(  # type: ignore[name-defined]
        "User", back_populates="api_keys"
    )

    @property
    def is_expired(self) -> bool:
        """Return ``True`` if the key has passed its expiry date."""
        if self.expires_at is None:
            return False
        return datetime.now(UTC) >= self.expires_at

    @property
    def is_valid(self) -> bool:
        """Return ``True`` if the key is neither revoked nor expired."""
        return not self.is_revoked and not self.is_expired

    def __repr__(self) -> str:
        return f"<ApiKey prefix={self.prefix!r} revoked={self.is_revoked}>"


from .user import User  # noqa: E402
