"""Application configuration loaded from environment variables.

Uses pydantic-settings so every value is validated at startup. If a critical
secret is missing or weak in production mode, the application refuses to boot.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Strongly-typed settings sourced from environment / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ----- Application -------------------------------------------------------
    app_name: str = "secrets-vault"
    app_env: Literal["development", "staging", "production"] = "development"
    app_debug: bool = False
    app_host: str = "0.0.0.0"  # noqa: S104 - intentional; container-bound by orchestrator
    app_port: int = 8000

    # ----- Crypto ------------------------------------------------------------
    vault_master_key: SecretStr = Field(..., min_length=32)
    vault_kdf_salt: str = Field(..., min_length=32)

    # ----- JWT ---------------------------------------------------------------
    jwt_secret_key: SecretStr = Field(..., min_length=32)
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60

    # ----- Database ----------------------------------------------------------
    database_url: str = "postgresql+psycopg://vault:vault@localhost:5432/vault"

    # ----- Logging -----------------------------------------------------------
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["json", "text"] = "json"

    # ----- Bootstrap admin ---------------------------------------------------
    bootstrap_admin_email: str = "admin@example.com"
    bootstrap_admin_password: SecretStr = Field(default=SecretStr("change-me"))

    # ------------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------------

    @field_validator("vault_kdf_salt")
    @classmethod
    def _validate_kdf_salt(cls, v: str) -> str:
        try:
            raw = bytes.fromhex(v)
        except ValueError as exc:
            raise ValueError("VAULT_KDF_SALT must be hex-encoded") from exc
        if len(raw) < 16:
            raise ValueError("VAULT_KDF_SALT must decode to at least 16 bytes (32 hex chars)")
        return v

    @field_validator("vault_master_key")
    @classmethod
    def _validate_master_key(cls, v: SecretStr) -> SecretStr:
        if v.get_secret_value().startswith("change-me"):
            # In production this will refuse to boot in the property check below.
            pass
        return v

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    def assert_production_safety(self) -> None:
        """Raise if running in production with insecure defaults."""
        if not self.is_production:
            return
        master = self.vault_master_key.get_secret_value()
        jwt = self.jwt_secret_key.get_secret_value()
        if master.startswith("change-me") or jwt.startswith("change-me"):
            raise RuntimeError(
                "Refusing to start: default 'change-me' secrets detected in production. "
                "Set VAULT_MASTER_KEY and JWT_SECRET_KEY to strong random values."
            )
        if self.app_debug:
            raise RuntimeError("APP_DEBUG must be false in production.")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance.

    Cached to avoid re-parsing env on every dependency injection.
    """
    settings = Settings()  # type: ignore[call-arg]
    settings.assert_production_safety()
    return settings
