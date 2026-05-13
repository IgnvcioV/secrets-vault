# Architecture

## Component Diagram

```
┌──────────────────────────────────────────────────────────────────┐
│                        secrets-vault                              │
│                                                                  │
│  ┌─────────────┐   ┌─────────────────────────────────────────┐  │
│  │   vault CLI │   │             FastAPI REST API             │  │
│  │  (Typer +   │   │  /auth  /secrets  /users  /audit         │  │
│  │   httpx)    │   │  /health  /ready  /docs                  │  │
│  └──────┬──────┘   └───────────────────────────────┬─────────┘  │
│         │ HTTP                                       │           │
│         └────────────────────┬────────────────────--┘           │
│                               │                                  │
│  ┌────────────────────────────▼────────────────────────────────┐ │
│  │                    Core Domain Services                      │ │
│  │                                                              │ │
│  │  ┌──────────────┐  ┌──────────────┐  ┌────────────────────┐ │ │
│  │  │  CryptoLayer │  │  AuthService │  │   SecretsService   │ │ │
│  │  │              │  │              │  │                    │ │ │
│  │  │ AES-256-GCM  │  │ hash_password│  │ create_secret      │ │ │
│  │  │ Argon2id KDF │  │ verify_pass  │  │ get_secret         │ │ │
│  │  │ encrypt/     │  │ create_token │  │ update_secret      │ │ │
│  │  │ decrypt      │  │ decode_token │  │ rotate_secret      │ │ │
│  │  │ build_aad    │  │ gen_api_key  │  │ delete_secret      │ │ │
│  │  └──────────────┘  └──────────────┘  └────────────────────┘ │ │
│  │                                                              │ │
│  │  ┌──────────────┐  ┌──────────────────────────────────────┐ │ │
│  │  │  RBAC Module │  │           AuditService               │ │ │
│  │  │              │  │                                      │ │ │
│  │  │ Role enum    │  │ log_event()  — append-only writes    │ │ │
│  │  │ require_role │  │ query()      — filtered reads        │ │ │
│  │  │ has_at_least │  └──────────────────────────────────────┘ │ │
│  │  └──────────────┘                                           │ │
│  └────────────────────────────────────────────────────────────-┘ │
│                               │                                  │
│  ┌────────────────────────────▼────────────────────────────────┐ │
│  │                   SQLAlchemy ORM Layer                       │ │
│  │                                                              │ │
│  │   User  Secret  SecretVersion  ApiKey  AuditEvent           │ │
│  │                                                              │ │
│  │   Alembic migrations (versioned schema evolution)           │ │
│  └────────────────────────────┬───────────────────────────────-┘ │
└───────────────────────────────┼──────────────────────────────────┘
                                 │
                    ┌────────────▼────────────┐
                    │   PostgreSQL 16          │
                    │  (SQLite for tests)      │
                    └─────────────────────────┘
```

## Data Model

```
users
  id UUID PK
  email VARCHAR(320) UNIQUE
  password_hash VARCHAR(1024)
  role ENUM(admin, writer, reader)
  is_active BOOLEAN
  created_at, updated_at TIMESTAMPTZ

secrets
  id UUID PK
  name VARCHAR(255) UNIQUE
  description TEXT
  current_version INT
  created_by_id UUID FK -> users.id
  is_deleted BOOLEAN
  created_at, updated_at TIMESTAMPTZ

secret_versions
  id UUID PK
  secret_id UUID FK -> secrets.id  (CASCADE DELETE)
  version INT
  ciphertext BYTEA  (AES-256-GCM envelope)
  created_by_id UUID FK -> users.id
  created_at TIMESTAMPTZ
  UNIQUE(secret_id, version)

api_keys
  id UUID PK
  name VARCHAR(255)
  key_hash VARCHAR(1024)   -- bcrypt hash
  prefix VARCHAR(20)       -- first 8 chars for display
  user_id UUID FK -> users.id  (CASCADE DELETE)
  scopes JSON
  last_used_at TIMESTAMPTZ
  expires_at TIMESTAMPTZ
  is_revoked BOOLEAN
  created_at TIMESTAMPTZ

audit_events  (APPEND-ONLY)
  id UUID PK
  actor_id UUID FK -> users.id (SET NULL on delete)
  actor_type ENUM(user, api_key, system)
  action VARCHAR(64)
  resource_type VARCHAR(64)
  resource_id VARCHAR(255)
  ip_address VARCHAR(45)
  user_agent VARCHAR(512)
  metadata JSON
  created_at TIMESTAMPTZ
```

## Encryption Flow

```
User input (plaintext)
        │
        ▼
   VAULT_MASTER_KEY  ──┐
   VAULT_KDF_SALT    ──┤  Argon2id (time=3, mem=64MiB)
                       ▼
                  DEK (32 bytes)  ← cached per SecretsService instance
                       │
                       ▼
            AES-256-GCM.encrypt(
              plaintext,
              nonce = os.urandom(12),
              aad = f"v={version};id={secret_id}"
            )
                       │
                       ▼
              envelope bytes:
              [0x01][12B nonce][ciphertext+16B tag]
                       │
                       ▼
              stored in secret_versions.ciphertext
```

**AAD binding**: the `secret_id` and `version` are embedded as Additional
Authenticated Data. This means a ciphertext for `DATABASE_URL:v1` cannot be
swapped into `STRIPE_KEY:v2` — the GCM tag verification would fail.

## Request Authentication Flow

```
HTTP Request
    │
    ├── Authorization: Bearer <JWT>
    │       │
    │       └── decode_access_token()
    │               │
    │               └── load User by sub (UUID)
    │
    └── X-API-Key: sv_<prefix>_<random>
            │
            └── lookup ApiKey by prefix
                    │
                    └── bcrypt.verify(full_key, key_hash)
                            │
                            └── load User via api_key.user_id
```
