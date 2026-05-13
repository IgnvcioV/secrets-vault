"""Role-based access control (RBAC) helpers.

Permission model
----------------
* **admin**  — full access: create/update/delete users, read/write/delete
  secrets, rotate, manage API keys, query audit log.
* **writer** — create secrets, update/rotate, read secrets, manage own API keys.
* **reader** — read secrets only (value + metadata).  No write access.

``require_role`` raises :class:`PermissionError` with a generic message so
callers convert it to HTTP 403 without leaking internal role details.
"""

from __future__ import annotations

from secrets_vault.models.user import UserRole

# Ordered privilege levels for ``has_at_least``
_ROLE_LEVEL: dict[UserRole, int] = {
    UserRole.reader: 0,
    UserRole.writer: 1,
    UserRole.admin: 2,
}


def has_at_least(user_role: UserRole, minimum: UserRole) -> bool:
    """Return ``True`` if *user_role* is at least as privileged as *minimum*."""
    return _ROLE_LEVEL[user_role] >= _ROLE_LEVEL[minimum]


def require_role(user_role: UserRole, *allowed_roles: UserRole) -> None:
    """Raise :class:`PermissionError` if *user_role* is not in *allowed_roles*.

    Parameters
    ----------
    user_role:
        Role of the current principal.
    *allowed_roles:
        Roles that are permitted to perform the action.

    Raises
    ------
    PermissionError
        If ``user_role`` is not among ``allowed_roles``.
    """
    if user_role not in allowed_roles:
        raise PermissionError("Insufficient permissions for this operation.")


def require_min_role(user_role: UserRole, minimum: UserRole) -> None:
    """Raise :class:`PermissionError` if *user_role* is below *minimum*.

    Parameters
    ----------
    user_role:
        Role of the current principal.
    minimum:
        Minimum required role.

    Raises
    ------
    PermissionError
        If ``user_role`` has lower privilege than ``minimum``.
    """
    if not has_at_least(user_role, minimum):
        raise PermissionError("Insufficient permissions for this operation.")
