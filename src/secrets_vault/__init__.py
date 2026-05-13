"""secrets-vault — Self-hosted secrets manager.

A small, security-first secrets management service:
  * AES-256-GCM authenticated encryption for every secret value.
  * Argon2id key derivation from a master key + per-deployment salt.
  * RBAC (admin / writer / reader) and per-secret access policies.
  * Append-only audit log of every read / write / rotation event.
  * REST API (FastAPI) and ergonomic CLI (Typer) sharing the same core.
"""

from __future__ import annotations

__version__ = "0.1.0"
__author__ = "Ignacio Araya"
__license__ = "MIT"
