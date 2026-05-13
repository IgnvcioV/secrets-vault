"""Pydantic request / response schemas for all API endpoints.

Keeping all schemas in one file reduces cross-import complexity and makes it
easy to see the full API surface at a glance.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from secrets_vault.models.user import UserRole

# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    """Body for POST /auth/login."""

    email: EmailStr
    password: str = Field(..., min_length=1)


class TokenResponse(BaseModel):
    """Issued JWT response."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds


class ApiKeyCreateRequest(BaseModel):
    """Body for POST /auth/api-keys."""

    name: str = Field(..., min_length=1, max_length=255)
    scopes: list[str] = Field(default_factory=list)
    expires_days: int | None = Field(default=None, ge=1, le=3650)


class ApiKeyCreatedResponse(BaseModel):
    """Response for POST /auth/api-keys — full key shown once."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str]
    expires_at: datetime | None
    full_key: str  # shown once; not stored


class ApiKeyListItem(BaseModel):
    """Single item in GET /auth/api-keys."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str]
    last_used_at: datetime | None
    expires_at: datetime | None
    is_revoked: bool
    created_at: datetime


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------


class SecretCreateRequest(BaseModel):
    """Body for POST /secrets."""

    name: str = Field(..., min_length=1, max_length=255, pattern=r"^[A-Za-z0-9_\-\.]+$")
    value: str = Field(..., min_length=1)
    description: str | None = Field(default=None, max_length=1000)

    @field_validator("name")
    @classmethod
    def name_no_spaces(cls, v: str) -> str:
        """Reject names containing whitespace."""
        if any(c.isspace() for c in v):
            raise ValueError("Secret name must not contain whitespace.")
        return v


class SecretUpdateRequest(BaseModel):
    """Body for PUT /secrets/{name}."""

    value: str = Field(..., min_length=1)
    description: str | None = Field(default=None, max_length=1000)


class SecretRotateRequest(BaseModel):
    """Body for POST /secrets/{name}/rotate."""

    value: str = Field(..., min_length=1)
    reason: str | None = Field(default=None, max_length=500)


class SecretMetadata(BaseModel):
    """Secret metadata without value (used in list and create responses)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str | None
    current_version: int
    is_deleted: bool
    created_at: datetime
    updated_at: datetime


class SecretResponse(SecretMetadata):
    """Secret with decrypted value (used in GET /secrets/{name})."""

    value: str
    version: int


class SecretVersionItem(BaseModel):
    """Single version entry in GET /secrets/{name}/versions."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    version: int
    created_at: datetime


class PaginatedSecrets(BaseModel):
    """Paginated list of secret metadata."""

    items: list[SecretMetadata]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


class UserCreateRequest(BaseModel):
    """Body for POST /users."""

    email: EmailStr
    password: str = Field(..., min_length=8)
    role: UserRole = UserRole.reader


class UserUpdateRequest(BaseModel):
    """Body for PATCH /users/{id}."""

    role: UserRole | None = None
    is_active: bool | None = None


class UserResponse(BaseModel):
    """User record without password."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    role: UserRole
    is_active: bool
    created_at: datetime


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


class AuditEventResponse(BaseModel):
    """Single audit event row."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_id: uuid.UUID | None
    actor_type: str
    action: str
    resource_type: str | None
    resource_id: str | None
    ip_address: str | None
    event_metadata: dict[str, Any] | None
    created_at: datetime


class PaginatedAuditEvents(BaseModel):
    """Paginated audit event list."""

    items: list[AuditEventResponse]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


class HealthResponse(BaseModel):
    """Response for GET /health."""

    status: str
    version: str


class ReadyResponse(BaseModel):
    """Response for GET /ready."""

    status: str
    db: str
