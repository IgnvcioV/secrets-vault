# Security Model

## Threat Model

### What secrets-vault protects against

| Threat | Mitigation |
|--------|-----------|
| **DB compromise** — attacker reads the database | Secrets are stored as AES-256-GCM ciphertext. Without `VAULT_MASTER_KEY`, data is useless. |
| **Ciphertext swapping** — attacker moves ciphertext between rows | AAD binding: each ciphertext is cryptographically bound to `(secret_id, version)`. |
| **Brute-force master key** | Argon2id KDF with memory=64MiB, time=3, parallelism=2 makes GPU attacks expensive. |
| **Stolen JWT** | Tokens expire in 60 minutes (configurable). No refresh tokens. |
| **Weak API key** | API keys are 43+ chars of `secrets.token_urlsafe(32)` — 256 bits of entropy. |
| **Credential stuffing** | Login failures are rate-limitable via reverse proxy (nginx/Caddy). |
| **Privilege escalation** | Role checked server-side on every request; JWT role is informational only. |
| **Secret value in logs** | All `SecretStr` fields redact on `.repr()`. Values never logged. |
| **Information leakage in errors** | Global exception handler returns only generic 500 messages in production. |
| **CSRF** | API is stateless (no cookies); Bearer token or API key header required. |

### What secrets-vault does NOT protect against

- **Compromise of the host running the vault** — if the attacker can read process memory or env vars, `VAULT_MASTER_KEY` is exposed.
- **Insider threats** — an admin user has full read access to all secrets.
- **Side-channel timing attacks** on login — we use `passlib` which is constant-time, but network latency may still vary.
- **Backup leaks** — database backups should also be encrypted at rest.

---

## Cryptographic Choices

### AES-256-GCM

- NIST SP 800-38D standard
- Authenticated Encryption with Associated Data (AEAD): provides confidentiality, integrity, and authenticity in one pass
- 256-bit key derived from master key (never stored)
- 96-bit random nonce per encryption operation
- 128-bit authentication tag automatically appended by the library

### Argon2id

Chosen over bcrypt/scrypt for:
- Memory-hardness (64 MiB) defeats GPU/ASIC cracking
- Hybrid of Argon2i (side-channel resistance) and Argon2d (time-memory tradeoff resistance)
- Winner of Password Hashing Competition (2015)
- Parameters: `time_cost=3, memory_cost=65536, parallelism=2` — ~80ms on commodity hardware

### JWT

- HS256 (HMAC-SHA256) with configurable `JWT_SECRET_KEY` (min 32 chars)
- Claims: `sub` (user UUID), `scopes`, `exp`
- No refresh tokens — reduced attack surface, users re-login after expiry

### API Keys

- Format: `sv_<8-char-prefix>_<43-char-random>` (base64url, 256 bits of entropy)
- Stored as bcrypt hash — full key shown once at creation
- Prefix stored in plaintext for `O(1)` DB lookup before hash comparison
- Revocation is immediate — flip `is_revoked=True`

---

## Deployment Security Recommendations

### Environment Variables

```bash
# Minimum 64 characters of entropy
VAULT_MASTER_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(64))")
VAULT_KDF_SALT=$(python3 -c "import secrets; print(secrets.token_hex(32))")
JWT_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(64))")
```

Never commit `.env` to git. Use:
- Docker secrets (`VAULT_MASTER_KEY` mounted as a Docker secret)
- AWS Secrets Manager / GCP Secret Manager / HashiCorp Vault for secrets-about-the-vault
- `chmod 600 .env` at minimum for local dev

### HTTPS

Always terminate TLS before the vault API. Recommended options:
- **Caddy** (automatic Let's Encrypt): `caddy reverse-proxy --from vault.example.com --to localhost:8000`
- **nginx** with certbot
- Cloud load balancer (ALB, GCE HTTPS LB)

### Database

- Use a dedicated DB user with `SELECT, INSERT, UPDATE, DELETE` only on the vault schema
- For the `audit_events` table, consider `REVOKE UPDATE, DELETE ON audit_events FROM vault_user` in production

### Network

- Bind `APP_HOST=127.0.0.1` and expose only via reverse proxy
- Firewall port 8000 from public internet
- Use VPC/private network isolation when deploying to cloud

### Monitoring

- Forward audit events to a SIEM (ship the `audit_events` table to Splunk/Elastic/Loki)
- Alert on `login.failed` bursts (brute force attempts)
- Alert on unexpected `secret.delete` or admin account creation

---

## Reporting Vulnerabilities

See [SECURITY.md](../SECURITY.md).
