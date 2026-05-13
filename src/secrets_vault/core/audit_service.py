"""Audit log service — append-only event recording and querying."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from secrets_vault.models.audit import ActorType, AuditAction, AuditEvent

logger = logging.getLogger(__name__)


class AuditService:
    """Write and query the immutable audit trail.

    Parameters
    ----------
    session:
        SQLAlchemy session used for persistence.  The caller owns the
        session lifecycle (commit / rollback).
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def log_event(
        self,
        *,
        action: str | AuditAction,
        actor_id: uuid.UUID | None = None,
        actor_type: ActorType = ActorType.user,
        resource_type: str | None = None,
        resource_id: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        **meta: Any,
    ) -> AuditEvent:
        """Persist a single audit event and return it (unflushed).

        Parameters
        ----------
        action:
            Standardized action code (use :class:`~secrets_vault.models.audit.AuditAction`).
        actor_id:
            UUID of the acting user / API key owner.  ``None`` for system events.
        actor_type:
            Discriminator for the actor field.
        resource_type:
            Logical type of the affected resource (e.g. ``"secret"``).
        resource_id:
            String identifier of the affected resource.
        ip_address:
            Client IP address.
        user_agent:
            HTTP User-Agent string.
        **meta:
            Arbitrary key-value pairs stored in the JSON ``metadata`` column.
        """
        event = AuditEvent(
            actor_id=actor_id,
            actor_type=actor_type,
            action=action.value if isinstance(action, AuditAction) else action,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            user_agent=user_agent,
            event_metadata=meta if meta else None,
        )
        self._session.add(event)
        logger.debug(
            "audit_event action=%s actor_id=%s resource=%s/%s",
            event.action,
            actor_id,
            resource_type,
            resource_id,
        )
        return event

    def query(
        self,
        *,
        actor_id: uuid.UUID | None = None,
        action: str | None = None,
        resource_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEvent]:
        """Return audit events matching the given filters.

        Parameters
        ----------
        actor_id:
            Filter by actor.
        action:
            Filter by exact action code.
        resource_type:
            Filter by resource type.
        since:
            Return events created at or after this UTC datetime.
        until:
            Return events created before this UTC datetime.
        limit:
            Maximum rows to return.
        offset:
            Pagination offset.
        """
        stmt = select(AuditEvent).order_by(AuditEvent.created_at.desc())

        if actor_id is not None:
            stmt = stmt.where(AuditEvent.actor_id == actor_id)
        if action is not None:
            stmt = stmt.where(AuditEvent.action == action)
        if resource_type is not None:
            stmt = stmt.where(AuditEvent.resource_type == resource_type)
        if since is not None:
            stmt = stmt.where(AuditEvent.created_at >= since)
        if until is not None:
            stmt = stmt.where(AuditEvent.created_at < until)

        stmt = stmt.offset(offset).limit(limit)
        return list(self._session.scalars(stmt).all())
