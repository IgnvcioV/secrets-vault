# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] — 2025-01-01

### Added

- **Core cryptography**: AES-256-GCM authenticated encryption with Argon2id key derivation
  - Versioned envelope format (`[0x01][12B nonce][ciphertext+tag]`)
  - AAD binding prevents ciphertext swapping between records

- **Data models**: `User`, `Secret`, `SecretVersion`, `ApiKey`, `AuditEvent`
  - UUID primary keys, timestamp tracking
  - Soft-delete for secrets
  - Append-only audit events

- **Database layer**: SQLAlchemy 2.x ORM with Alembic migrations
  - PostgreSQL in production, SQLite for testing
  - Initial migration creating all tables

- **Core services**:
  - `SecretsService`: create / get / list / update / rotate / delete with versioning
  - `AuditService`: log and query the immutable audit trail
  - `AuthService`: password hashing (bcrypt), JWT issuance/validation, API key generation
  - `RBAC`: `admin` / `writer` / `reader` roles with `require_role` / `require_min_role`

- **REST API** (FastAPI):
  - `POST /auth/login` — JWT authentication
  - `POST|GET|DELETE /auth/api-keys` — machine-to-machine auth
  - `POST|GET|PUT|DELETE /secrets` + rotate + versions
  - `POST|GET|PATCH /users` — admin user management
  - `GET /audit` — paginated audit log with filters
  - `GET /health` + `GET /ready` — liveness and readiness probes
  - Structured request logging, security headers, global error handler

- **CLI** (Typer + Rich):
  - `vault init` — generate `.env` with random secrets
  - `vault login` — authenticate and store JWT
  - `vault secrets set|get|list|rm|rotate`
  - `vault audit list`
  - `vault keys create|list|revoke`

- **Operational scripts**:
  - `bootstrap.py` — idempotent admin user creation on container start
  - `dev-setup.sh` — one-command local dev environment

- **CI/CD** (GitHub Actions):
  - `ci.yml`: lint (ruff + black) + test matrix (Python 3.11, 3.12) + Docker build
  - `release.yml`: GHCR push + GitHub Release on tag push

- **Docker**: multi-stage production image, `docker-compose.yml` with PostgreSQL

- **Documentation**: README, architecture, security, API reference, deployment guide,
  CHANGELOG, CONTRIBUTING, SECURITY policy

[0.1.0]: https://github.com/IgnvcioV/secrets-vault/releases/tag/v0.1.0
