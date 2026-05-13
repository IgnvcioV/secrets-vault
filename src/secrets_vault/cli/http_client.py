"""Thin HTTP client wrapper used by CLI commands."""

from __future__ import annotations

import json
import sys
from typing import Any

import httpx
from rich.console import Console

from secrets_vault.cli.config import load_token

console = Console(stderr=True)


def _build_headers(token: str | None = None, api_key: str | None = None) -> dict[str, str]:
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif api_key:
        headers["X-API-Key"] = api_key
    return headers


def get_client(server_url: str, *, token: str | None = None) -> httpx.Client:
    """Return a configured httpx client for the vault server."""
    stored_token = token or load_token()
    return httpx.Client(
        base_url=server_url,
        headers=_build_headers(token=stored_token),
        timeout=30.0,
    )


def handle_response(response: httpx.Response, *, exit_on_error: bool = True) -> Any:
    """Parse JSON response, printing errors and optionally exiting."""
    try:
        data = response.json()
    except json.JSONDecodeError:
        data = {"detail": response.text}

    if response.is_error:
        detail = data.get("detail", "Unknown error") if isinstance(data, dict) else str(data)
        console.print(f"[red]Error {response.status_code}:[/red] {detail}")
        if exit_on_error:
            sys.exit(1)
    return data
