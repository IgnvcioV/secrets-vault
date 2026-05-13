# Deployment Guide

## Docker Compose (Recommended for self-hosting)

```bash
git clone https://github.com/IgnvcioV/secrets-vault.git
cd secrets-vault

# Generate secrets and start
cp .env.example .env
./scripts/dev-setup.sh

# Or start manually after editing .env
docker compose up -d
```

The compose file starts PostgreSQL + the vault API. On first boot:
1. Alembic runs `upgrade head`
2. The bootstrap script creates the admin user from `BOOTSTRAP_ADMIN_EMAIL/PASSWORD`
3. Uvicorn starts serving on port 8000

---

## Fly.io

```bash
# Install flyctl: https://fly.io/docs/hands-on/install-flyctl/
fly launch --name secrets-vault --region sjc

# Create a Postgres cluster
fly postgres create --name secrets-vault-db --region sjc
fly postgres attach secrets-vault-db

# Set secrets
fly secrets set \
  VAULT_MASTER_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(64))") \
  VAULT_KDF_SALT=$(python3 -c "import secrets; print(secrets.token_hex(32))") \
  JWT_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(64))") \
  BOOTSTRAP_ADMIN_EMAIL=admin@example.com \
  BOOTSTRAP_ADMIN_PASSWORD=$(python3 -c "import secrets; print(secrets.token_urlsafe(24))")

fly deploy
```

**fly.toml** example:
```toml
app = "secrets-vault"
primary_region = "sjc"

[build]

[http_service]
  internal_port = 8000
  force_https = true
  auto_stop_machines = true
  auto_start_machines = true
  min_machines_running = 1

[env]
  APP_ENV = "production"
  APP_DEBUG = "false"
  LOG_FORMAT = "json"
```

---

## VPS (Ubuntu 22.04)

```bash
# Install Docker
curl -fsSL https://get.docker.com | sh
usermod -aG docker $USER

# Clone and configure
git clone https://github.com/IgnvcioV/secrets-vault.git /opt/secrets-vault
cd /opt/secrets-vault
cp .env.example .env
# Edit .env with production values and APP_ENV=production

# Install Caddy for HTTPS
apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" > /etc/apt/sources.list.d/caddy-stable.list
apt update && apt install caddy

# Caddyfile
cat > /etc/caddy/Caddyfile <<EOF
vault.example.com {
  reverse_proxy localhost:8000
}
EOF
systemctl reload caddy

# Start vault
docker compose -f /opt/secrets-vault/docker-compose.yml up -d
```

---

## Railway

1. Create a new project on [Railway](https://railway.app)
2. Add a PostgreSQL service
3. Deploy from GitHub by connecting this repo
4. Set environment variables in the Railway dashboard:
   - `VAULT_MASTER_KEY`, `VAULT_KDF_SALT`, `JWT_SECRET_KEY`
   - `DATABASE_URL` — use the Railway-provided connection string
   - `APP_ENV=production`, `APP_DEBUG=false`

Railway automatically handles HTTPS via its proxy.

---

## Production Checklist

- [ ] `APP_ENV=production` — disables `/docs` and debug mode
- [ ] `APP_DEBUG=false`
- [ ] Strong `VAULT_MASTER_KEY`, `JWT_SECRET_KEY` (64+ char random)
- [ ] `VAULT_KDF_SALT` is 32+ hex bytes of random data
- [ ] HTTPS termination in front of the API
- [ ] DB user has minimal permissions (no CREATE/DROP)
- [ ] `audit_events` table has `REVOKE UPDATE, DELETE` for extra protection
- [ ] Backup strategy for the PostgreSQL data volume
- [ ] Log shipping to external SIEM
- [ ] `.env` file is `chmod 600` and not committed to git
