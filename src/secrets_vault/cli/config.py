"""CLI configuration — server URL and auth token persistence.

Config file: ``~/.config/secrets-vault/config.toml``
Token file:  ``~/.config/secrets-vault/token``
"""

from __future__ import annotations

import os
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]

_CONFIG_DIR = Path.home() / ".config" / "secrets-vault"
_CONFIG_FILE = _CONFIG_DIR / "config.toml"
_TOKEN_FILE = _CONFIG_DIR / "token"

DEFAULT_SERVER = "http://localhost:8000"


def get_server_url(override: str | None = None) -> str:
    """Return the vault server URL.

    Resolution order: CLI flag > env var ``VAULT_SERVER`` > config file > default.
    """
    if override:
        return override.rstrip("/")
    env_url = os.environ.get("VAULT_SERVER")
    if env_url:
        return env_url.rstrip("/")
    if _CONFIG_FILE.exists():
        data = tomllib.loads(_CONFIG_FILE.read_text())
        url = data.get("server", {}).get("url", DEFAULT_SERVER)
        return str(url).rstrip("/")
    return DEFAULT_SERVER


def save_server_url(url: str) -> None:
    """Persist server URL in the config file."""
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    _CONFIG_FILE.write_text(f'[server]\nurl = "{url}"\n', encoding="utf-8")


def save_token(token: str) -> None:
    """Save the JWT token to the token file with restricted permissions."""
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    _TOKEN_FILE.write_text(token, encoding="utf-8")
    _TOKEN_FILE.chmod(0o600)


def load_token() -> str | None:
    """Return the stored JWT token or ``None`` if none exists."""
    if _TOKEN_FILE.exists():
        return _TOKEN_FILE.read_text(encoding="utf-8").strip() or None
    return None


def clear_token() -> None:
    """Remove the stored token (logout)."""
    if _TOKEN_FILE.exists():
        _TOKEN_FILE.unlink()
