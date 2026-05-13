"""Bootstrap script — creates the initial admin user if none exist.

Idempotent: safe to run on every container start.

Usage
-----
    python -m secrets_vault.scripts.bootstrap
"""

from __future__ import annotations

import logging
import sys

from sqlalchemy import select

from secrets_vault.config import get_settings
from secrets_vault.core.auth import hash_password
from secrets_vault.db.session import AsyncSessionLocal
from secrets_vault.models.user import User, UserRole

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def bootstrap() -> None:
    """Create the bootstrap admin user if no users exist."""
    settings = get_settings()
    session = AsyncSessionLocal()

    try:
        existing = session.scalars(select(User).limit(1)).first()
        if existing is not None:
            logger.info("Bootstrap skipped — users already exist.")
            return

        email = settings.bootstrap_admin_email
        password = settings.bootstrap_admin_password.get_secret_value()

        admin = User(
            email=email,
            password_hash=hash_password(password),
            role=UserRole.admin,
            is_active=True,
        )
        session.add(admin)
        session.commit()
        logger.info("Bootstrap complete — admin user created: %s", email)

    except Exception:
        session.rollback()
        logger.exception("Bootstrap failed")
        sys.exit(1)
    finally:
        session.close()


if __name__ == "__main__":
    bootstrap()
