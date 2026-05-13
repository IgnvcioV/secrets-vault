"""Secret CRUD endpoints with versioning."""

from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import func, select

from secrets_vault.api.deps import (
    AdminUser,
    CurrentUser,
    DBSession,
    SecretsSvc,
    WriterUser,
)
from secrets_vault.api.schemas import (
    PaginatedSecrets,
    SecretCreateRequest,
    SecretMetadata,
    SecretResponse,
    SecretRotateRequest,
    SecretUpdateRequest,
    SecretVersionItem,
)
from secrets_vault.core.secrets_service import SecretNotFoundError
from secrets_vault.models.secret import Secret

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/secrets", tags=["secrets"])


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("", response_model=SecretMetadata, status_code=status.HTTP_201_CREATED)
def create_secret(
    body: SecretCreateRequest,
    request: Request,
    current_user: WriterUser,
    svc: SecretsSvc,
) -> SecretMetadata:
    """Create a new secret (writer+)."""
    try:
        secret = svc.create_secret(
            name=body.name,
            value=body.value,
            description=body.description,
            actor=current_user,
            ip_address=_ip(request),
        )
    except Exception as exc:
        if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"A secret named '{body.name}' already exists.",
            ) from exc
        raise
    return SecretMetadata.model_validate(secret)


@router.get("", response_model=PaginatedSecrets)
def list_secrets(
    current_user: CurrentUser,
    svc: SecretsSvc,
    session: DBSession,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedSecrets:
    """List all active secrets without values (reader+)."""
    items = svc.list_secrets(limit=limit, offset=offset)
    total_stmt = select(func.count()).select_from(Secret).where(Secret.is_deleted.is_(False))
    total = session.scalar(total_stmt) or 0
    return PaginatedSecrets(
        items=[SecretMetadata.model_validate(s) for s in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{name}", response_model=SecretResponse)
def get_secret(
    name: str,
    request: Request,
    current_user: CurrentUser,
    svc: SecretsSvc,
) -> SecretResponse:
    """Retrieve a secret's current value (reader+). Writes an audit READ event."""
    try:
        secret, value = svc.get_secret(name, actor=current_user, ip_address=_ip(request))
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return SecretResponse(
        id=secret.id,
        name=secret.name,
        description=secret.description,
        current_version=secret.current_version,
        is_deleted=secret.is_deleted,
        created_at=secret.created_at,
        updated_at=secret.updated_at,
        value=value,
        version=secret.current_version,
    )


@router.put("/{name}", response_model=SecretMetadata)
def update_secret(
    name: str,
    body: SecretUpdateRequest,
    request: Request,
    current_user: WriterUser,
    svc: SecretsSvc,
) -> SecretMetadata:
    """Update a secret's value, creating a new version (writer+)."""
    try:
        secret = svc.update_secret(
            name,
            value=body.value,
            actor=current_user,
            ip_address=_ip(request),
        )
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return SecretMetadata.model_validate(secret)


@router.post("/{name}/rotate", response_model=SecretMetadata)
def rotate_secret(
    name: str,
    body: SecretRotateRequest,
    request: Request,
    current_user: WriterUser,
    svc: SecretsSvc,
) -> SecretMetadata:
    """Rotate a secret's value (writer+)."""
    try:
        secret = svc.rotate_secret(
            name,
            value=body.value,
            actor=current_user,
            reason=body.reason,
            ip_address=_ip(request),
        )
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return SecretMetadata.model_validate(secret)


@router.delete("/{name}", status_code=status.HTTP_204_NO_CONTENT)
def delete_secret(
    name: str,
    request: Request,
    current_user: AdminUser,
    svc: SecretsSvc,
) -> None:
    """Soft-delete a secret (admin only)."""
    try:
        svc.delete_secret(name, actor=current_user, ip_address=_ip(request))
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/{name}/versions", response_model=list[SecretVersionItem])
def get_secret_versions(
    name: str,
    current_user: CurrentUser,
    svc: SecretsSvc,
) -> list[SecretVersionItem]:
    """List all versions of a secret without values (reader+)."""
    try:
        versions = svc.get_versions(name)
    except SecretNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return [SecretVersionItem.model_validate(v) for v in versions]
