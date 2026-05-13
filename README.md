# secrets-vault

[![CI](https://github.com/IgnvcioV/secrets-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/IgnvcioV/secrets-vault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/docker-ghcr.io%2FIgnvcioV%2Fsecrets--vault-blue)](https://ghcr.io/IgnvcioV/secrets-vault)

> **Self-hosted secrets manager** with AES-256-GCM encryption, Argon2id key derivation, role-based access control, full audit trail, REST API, and CLI.

```
 ___  ___  __   ____  ____  ____  ___    _  _  __   _  _  __  ____
/ __)/ __)(  ) / ___)(  _ \(  __)/ __)  /\/_\ (  ) / )( \(  )(_  _)
\__ \\__ \ )(  \___ \ )   / ) _) \__ \  /    \ )( \ ) \/ ( )(   )(
(___/(___/(__) (____/(__\_)(____)(___/ /_/\/\_\(__/ \____/(__) (__)
```

---

## Why

Most teams leak secrets in `.env` files, Slack messages, or git history. `secrets-vault` gives you a self-hosted, audited, encrypted alternative with fine-grained RBAC — so every access to every secret is logged, and nothing ever sits in plaintext on disk.

---

## Features

- **AES-256-GCM** authenticated encryption — every secret is encrypted at rest
- **Argon2id** key derivation — memory-hard KDF protects against brute-force attacks
- **Versioned secrets** — every update creates a new version; full history retained
- **RBAC** — `admin` / `writer` / `reader` roles with granular endpoint enforcement
- **Immutable audit log** — every read, write, delete, and login attempt is recorded
- **JWT + API Key** authentication — use JWT for humans, API keys for CI/CD pipelines
- **REST API** with auto-generated OpenAPI docs (`/docs`)
- **CLI** with rich output — `vault secrets get MY_KEY`
- **Docker-ready** — multi-stage image, docker compose for local dev
- **Alembic migrations** — schema versioning for production deployments

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     secrets-vault                        │
│                                                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────────┐  │
│  │   CLI    │  │ REST API │  │   Bootstrap Script   │  │
│  │ (Typer)  │  │(FastAPI) │  │  (container init)    │  │
│  └────┬─────┘  └────┬─────┘  └──────────────────────┘  │
│       │              │                                   │
│  ┌────▼──────────────▼──────────────────────────────┐   │
│  │                 Core Services                     │   │
│  │  ┌───────────┐ ┌──────────┐ ┌─────────────────┐  │   │
│  │  │  Crypto   │ │   Auth   │ │ SecretsService  │  │   │
│  │  │AES-256-GCM│ │ JWT/RBAC │ │  +AuditService  │  │   │
│  │  └───────────┘ └──────────┘ └─────────────────┘  │   │
│  └─────────────────────────────────────────────────-─┘   │
│                           │                              │
│  ┌────────────────────────▼──────────────────────────┐   │
│  │              SQLAlchemy ORM + Alembic              │   │
│  │   users  secrets  secret_versions  api_keys  audit │   │
│  └────────────────────────┬──────────────────────────┘   │
│                            │                             │
│                    ┌───────▼───────┐                     │
│                    │  PostgreSQL   │                     │
│                    └───────────────┘                     │
└─────────────────────────────────────────────────────────┘
```

---

## Quick Start

```bash
# 1. Clone
git clone https://github.com/IgnvcioV/secrets-vault.git && cd secrets-vault

# 2. Generate secrets and start services
cp .env.example .env && ./scripts/dev-setup.sh

# 3. Done — API is running
curl http://localhost:8000/health
```

---

## Usage

### CLI

```bash
# Initialize .env with random secrets
vault init

# Login (stores JWT in ~/.config/secrets-vault/token)
vault login

# Store a secret
vault secrets set DATABASE_URL
# or pipe it
echo "postgres://..." | vault secrets set DATABASE_URL --from-stdin

# Retrieve a secret
vault secrets get DATABASE_URL
vault secrets get DATABASE_URL --export   # outputs: export DATABASE_URL='...'
vault secrets get DATABASE_URL --json

# List all secrets
vault secrets list

# Rotate a secret
vault secrets rotate DATABASE_URL --reason "quarterly rotation"

# Manage API keys
vault keys create ci-pipeline --scopes read,write
vault keys list
vault keys revoke <key-id>

# Query audit log
vault audit list --limit 100
```

### API (curl)

```bash
# Login
TOKEN=$(curl -sX POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"YOUR_PASSWORD"}' \
  | jq -r .access_token)

# Create a secret
curl -sX POST http://localhost:8000/secrets \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"STRIPE_KEY","value":"sk_live_...","description":"Stripe production key"}'

# Read a secret
curl -s http://localhost:8000/secrets/STRIPE_KEY \
  -H "Authorization: Bearer $TOKEN"

# List secrets
curl -s "http://localhost:8000/secrets?limit=50" \
  -H "Authorization: Bearer $TOKEN"

# Rotate
curl -sX POST http://localhost:8000/secrets/STRIPE_KEY/rotate \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"value":"sk_live_NEW...","reason":"key compromised"}'
```

---

## Security Model

| Layer | Mechanism |
|-------|-----------|
| **Encryption at rest** | AES-256-GCM — AEAD, FIPS-approved |
| **Key derivation** | Argon2id (time=3, mem=64MiB) — memory-hard |
| **AAD binding** | Each ciphertext is bound to `secret_id:version` — prevents ciphertext swapping |
| **Authentication** | HS256 JWT (60 min) or bcrypt-hashed API keys |
| **Authorization** | RBAC — admin / writer / reader |
| **Audit** | Append-only log — every access recorded |
| **Transport** | HTTPS enforced in production (terminate at load balancer / Caddy) |
| **Secrets in logs** | Never — all `SecretStr` fields redacted |

The master key (`VAULT_MASTER_KEY`) is never stored — it is used at runtime to
derive the Data Encryption Key via Argon2id. Rotating the master key requires
re-encrypting all secret versions.

See [docs/security.md](docs/security.md) for the full threat model.

---

## Roadmap

- [ ] Master key rotation CLI command (`vault rekey`)
- [ ] TOTP / WebAuthn 2FA for human logins
- [ ] Namespace / project isolation for multi-tenant deployments
- [ ] Webhook notifications on secret access
- [ ] Kubernetes secret sync (external-secrets operator)
- [ ] Vault-compatible HTTP API shim for drop-in migration

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for commit conventions, branching strategy, and PR guidelines.

---

## License

MIT © [Ignacio Araya](https://github.com/IgnvcioV)

---

<p align="center">Built by <a href="https://github.com/IgnvcioV">Ignacio Araya</a></p>
