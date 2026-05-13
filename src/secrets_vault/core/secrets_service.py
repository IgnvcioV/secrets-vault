"""Domain service for secret CRUD with versioning and encryption.

Every mutating operation:
1. Encrypts / decrypts using AES-256-GCM via :mod:`~secrets_vault.core.crypto`.
2. Writes an :class:`~secrets_vault.models.audit.AuditEvent` via
   :class:`~secrets_vault.core.audit_service.AuditService`.
3. Returns decrypted values **only** when explicitly requested (GET by name).

The DEK is derived once per :class:`SecretsService` instance and cached —
Argon2id is intentionally slow so we must not re-derive on every request.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from secrets_vault.core.audit_service import AuditService
from secrets_vault.core.crypto import build_aad, decrypt_str, derive_key, encrypt_str
from secrets_vault.models.audit import ActorType, AuditAction
from secrets_vault.models.secret import Secret, SecretVersion
from secrets_vault.models.user import User

logger = logging.getLogger(__name__)


class SecretNotFoundError(Exception):
    """Raised when a requested secret does not exist or is deleted."""


class SecretsService:
    """High-level operations over secrets with crypto + audit integration.

    Parameters
    ----------
    session:
        Active SQLAlchemy session.
    master_key:
        Operator master key (plaintext) used to derive the DEK.
    kdf_salt:
        Hex-encoded deployment salt (matches ``VAULT_KDF_SALT``).
    audit:
        :class:`~secrets_vault.core.audit_service.AuditService` instance.
    """

    def __init__(
        self,
        session: Session,
        master_key: str,
        kdf_salt: str,
        audit: AuditService,
    ) -> None:
        self._session = session
        self._audit = audit
        # Derive DEK once and cache — Argon2id is intentionally slow.
        self._dek: bytes = derive_key(master_key, bytes.fromhex(kdf_salt))

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _get_or_raise(self, name: str) -> Secret:
        stmt = select(Secret).where(Secret.name == name, Secret.is_deleted.is_(False))
        secret = self._session.scalars(stmt).first()
        if secret is None:
            raise SecretNotFoundError(f"Secret '{name}' not found.")
        return secret

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_secret(
        self,
        *,
        name: str,
        value: str,
        description: str | None,
        actor: User,
        ip_address: str | None = None,
    ) -> Secret:
        """Create a new secret at version 1.

        Parameters
        ----------
        name:
            Unique identifier for the secret.
        value:
            Plaintext value to encrypt and store.
        description:
            Optional human-readable note.
        actor:
            User performing the operation.
        ip_address:
            Request IP for audit trail.
        """
        secret = Secret(
            name=name,
            description=description,
            current_version=1,
            created_by_id=actor.id,
        )
        self._session.add(secret)
        self._session.flush()  # get the ID

        aad = build_aad(str(secret.id), 1)
        ciphertext = encrypt_str(value, self._dek, aad=aad)

        version = SecretVersion(
            secret_id=secret.id,
            version=1,
            ciphertext=ciphertext,
            created_by_id=actor.id,
        )
        self._session.add(version)

        self._audit.log_event(
            action=AuditAction.secret_create,
            actor_id=actor.id,
            actor_type=ActorType.user,
            resource_type="secret",
            resource_id=name,
            ip_address=ip_address,
        )
        logger.info("secret_create name=%r by=%s", name, actor.id)
        return secret

    def get_secret(
        self,
        name: str,
        *,
        actor: User,
        ip_address: str | None = None,
    ) -> tuple[Secret, str]:
        """Return (Secret, decrypted_value) for the current version.

        Parameters
        ----------
        name:
            Secret name.
        actor:
            Requesting user.
        ip_address:
            Request IP for audit trail.
        """
        secret = self._get_or_raise(name)
        stmt = select(SecretVersion).where(
            SecretVersion.secret_id == secret.id,
            SecretVersion.version == secret.current_version,
        )
        version_row = self._session.scalars(stmt).first()
        if version_row is None:
            raise SecretNotFoundError(f"Version {secret.current_version} not found for '{name}'.")

        aad = build_aad(str(secret.id), secret.current_version)
        value = decrypt_str(version_row.ciphertext, self._dek, aad=aad)

        self._audit.log_event(
            action=AuditAction.secret_read,
            actor_id=actor.id,
            actor_type=ActorType.user,
            resource_type="secret",
            resource_id=name,
            ip_address=ip_address,
        )
        return secret, value

    def list_secrets(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Secret]:
        """Return paginated list of active secrets (no values)."""
        stmt = (
            select(Secret)
            .where(Secret.is_deleted.is_(False))
            .order_by(Secret.name)
            .offset(offset)
            .limit(limit)
        )
        return list(self._session.scalars(stmt).all())

    def update_secret(
        self,
        name: str,
        *,
        value: str,
        actor: User,
        ip_address: str | None = None,
    ) -> Secret:
        """Update a secret's value (creates a new version).

        Parameters
        ----------
        name:
            Target secret name.
        value:
            New plaintext value.
        actor:
            User performing the update.
        ip_address:
            Request IP for audit trail.
        """
        secret = self._get_or_raise(name)
        new_version = secret.current_version + 1

        aad = build_aad(str(secret.id), new_version)
        ciphertext = encrypt_str(value, self._dek, aad=aad)

        version_row = SecretVersion(
            secret_id=secret.id,
            version=new_version,
            ciphertext=ciphertext,
            created_by_id=actor.id,
        )
        self._session.add(version_row)
        secret.current_version = new_version

        self._audit.log_event(
            action=AuditAction.secret_update,
            actor_id=actor.id,
            actor_type=ActorType.user,
            resource_type="secret",
            resource_id=name,
            ip_address=ip_address,
            new_version=new_version,
        )
        logger.info("secret_update name=%r new_version=%d by=%s", name, new_version, actor.id)
        return secret

    def rotate_secret(
        self,
        name: str,
        *,
        value: str,
        actor: User,
        reason: str | None = None,
        ip_address: str | None = None,
    ) -> Secret:
        """Rotate a secret — semantically identical to update but logged separately.

        Parameters
        ----------
        reason:
            Optional human-readable explanation stored in audit metadata.
        """
        secret = self._get_or_raise(name)
        new_version = secret.current_version + 1

        aad = build_aad(str(secret.id), new_version)
        ciphertext = encrypt_str(value, self._dek, aad=aad)

        version_row = SecretVersion(
            secret_id=secret.id,
            version=new_version,
            ciphertext=ciphertext,
            created_by_id=actor.id,
        )
        self._session.add(version_row)
        secret.current_version = new_version

        meta: dict[str, Any] = {"new_version": new_version}
        if reason:
            meta["reason"] = reason

        self._audit.log_event(
            action=AuditAction.secret_rotate,
            actor_id=actor.id,
            actor_type=ActorType.user,
            resource_type="secret",
            resource_id=name,
            ip_address=ip_address,
            **meta,
        )
        logger.info("secret_rotate name=%r new_version=%d by=%s", name, new_version, actor.id)
        return secret

    def delete_secret(
        self,
        name: str,
        *,
        actor: User,
        ip_address: str | None = None,
    ) -> Secret:
        """Soft-delete a secret (admin only — enforced at the API layer).

        Parameters
        ----------
        name:
            Target secret name.
        actor:
            User performing the deletion.
        ip_address:
            Request IP for audit trail.
        """
        secret = self._get_or_raise(name)
        secret.is_deleted = True

        self._audit.log_event(
            action=AuditAction.secret_delete,
            actor_id=actor.id,
            actor_type=ActorType.user,
            resource_type="secret",
            resource_id=name,
            ip_address=ip_address,
        )
        logger.info("secret_delete name=%r by=%s", name, actor.id)
        return secret

    def get_versions(self, name: str) -> list[SecretVersion]:
        """Return version history for a secret (no ciphertext decrypted)."""
        secret = self._get_or_raise(name)
        stmt = (
            select(SecretVersion)
            .where(SecretVersion.secret_id == secret.id)
            .order_by(SecretVersion.version)
        )
        return list(self._session.scalars(stmt).all())
