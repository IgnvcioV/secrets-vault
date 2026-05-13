"""Authentication helpers: password hashing, JWT, and API key generation.

Design decisions
----------------
* **bcrypt** — industry standard, work factor configurable.
* **python-jose** for HS256 JWT — simple symmetric signing fits a
  self-hosted deployment; swap to RS256 by replacing the secret with a key pair.
* **API key format**: ``sv_<8-char-prefix>_<32-char-random>`` — the prefix is
  safe to display in lists; the full key is shown once and hashed.
"""

from __future__ import annotations

import logging
import secrets
import string
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import bcrypt
from jose import JWTError, jwt

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

_BCRYPT_ROUNDS = 12


def hash_password(plain: str) -> str:
    """Return a bcrypt hash of *plain*.

    Parameters
    ----------
    plain:
        The user-supplied plaintext password.

    Returns
    -------
    str
        A bcrypt hash string safe to store in the database.
    """
    hashed: bytes = bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS))
    return hashed.decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    """Return ``True`` if *plain* matches *hashed*.

    Parameters
    ----------
    plain:
        The candidate password provided at login.
    hashed:
        The stored bcrypt hash from the database.
    """
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------


@dataclass
class TokenPayload:
    """Decoded JWT payload.

    Attributes
    ----------
    sub:
        Subject — the user's UUID string.
    scopes:
        List of permission strings attached to this token.
    exp:
        Expiry datetime (UTC).
    """

    sub: str
    scopes: list[str]
    exp: datetime


def create_access_token(
    subject: str,
    scopes: list[str],
    *,
    secret_key: str,
    algorithm: str = "HS256",
    expire_minutes: int = 60,
) -> str:
    """Issue a signed JWT access token.

    Parameters
    ----------
    subject:
        Opaque identifier embedded as ``sub`` claim (typically user UUID).
    scopes:
        List of permission strings embedded in the token.
    secret_key:
        HMAC signing secret from settings.
    algorithm:
        Signing algorithm (default: ``HS256``).
    expire_minutes:
        Token lifetime in minutes.

    Returns
    -------
    str
        Compact JWT string.
    """
    expire = datetime.now(UTC) + timedelta(minutes=expire_minutes)
    claims: dict[str, Any] = {
        "sub": subject,
        "scopes": scopes,
        "exp": expire,
    }
    return jwt.encode(claims, secret_key, algorithm=algorithm)


def decode_access_token(token: str, *, secret_key: str, algorithm: str = "HS256") -> TokenPayload:
    """Verify and decode a JWT access token.

    Parameters
    ----------
    token:
        Compact JWT string.
    secret_key:
        HMAC signing secret.
    algorithm:
        Signing algorithm (must match the issuer).

    Returns
    -------
    TokenPayload

    Raises
    ------
    ValueError
        If the token is invalid, expired, or missing required claims.
    """
    try:
        payload = jwt.decode(token, secret_key, algorithms=[algorithm])
    except JWTError as exc:
        raise ValueError(f"Invalid token: {exc}") from exc

    sub = payload.get("sub")
    if not sub:
        raise ValueError("Token missing 'sub' claim")

    exp_raw = payload.get("exp")
    if exp_raw is None:
        raise ValueError("Token missing 'exp' claim")

    exp = datetime.fromtimestamp(float(exp_raw), tz=UTC)
    scopes: list[str] = payload.get("scopes", [])
    return TokenPayload(sub=str(sub), scopes=scopes, exp=exp)


# ---------------------------------------------------------------------------
# API key generation
# ---------------------------------------------------------------------------

_SAFE_CHARS = string.ascii_letters + string.digits


def generate_api_key() -> tuple[str, str, str]:
    """Generate a new API key triple.

    Returns
    -------
    (full_key, prefix, key_hash) where:

    * ``full_key`` — ``sv_<prefix>_<random>`` — shown to the user once.
    * ``prefix``   — 8-char human-visible identifier.
    * ``key_hash`` — bcrypt hash of ``full_key`` stored in DB.
    """
    prefix = "".join(secrets.choice(_SAFE_CHARS) for _ in range(8))
    random_part = secrets.token_urlsafe(32)
    full_key = f"sv_{prefix}_{random_part}"
    # Hash first 72 bytes only — bcrypt limit; full_key is ~55 chars so fine
    key_hash_bytes: bytes = bcrypt.hashpw(
        full_key.encode("utf-8"), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)
    )
    return full_key, prefix, key_hash_bytes.decode("utf-8")


def verify_api_key(full_key: str, stored_hash: str) -> bool:
    """Return ``True`` if ``full_key`` matches the stored bcrypt hash."""
    return bcrypt.checkpw(full_key.encode("utf-8"), stored_hash.encode("utf-8"))
