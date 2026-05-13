"""Audit log query endpoint (admin only)."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime

from fastapi import APIRouter

from secrets_vault.api.deps import AdminUser, AuditSvc
from secrets_vault.api.schemas import AuditEventResponse, PaginatedAuditEvents

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=PaginatedAuditEvents)
def list_audit_events(
    current_user: AdminUser,
    audit: AuditSvc,
    actor_id: uuid.UUID | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 50,
    offset: int = 0,
) -> PaginatedAuditEvents:
    """Query the audit trail with optional filters (admin only)."""
    events = audit.query(
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )
    # Total count (without offset/limit) for proper pagination headers
    total_events = audit.query(
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        since=since,
        until=until,
        limit=10_000,
        offset=0,
    )
    return PaginatedAuditEvents(
        items=[AuditEventResponse.model_validate(e) for e in events],
        total=len(total_events),
        limit=limit,
        offset=offset,
    )
