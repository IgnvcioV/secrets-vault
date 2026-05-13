#!/usr/bin/env bash
# =============================================================================
# dev-setup.sh — Generate .env with random secrets and start docker compose
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
ENV_FILE="$PROJECT_ROOT/.env"

echo "▶ secrets-vault dev setup"

if [[ -f "$ENV_FILE" ]]; then
  read -rp ".env already exists. Overwrite? [y/N] " confirm
  if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
    echo "Skipping .env generation."
  else
    generate=true
  fi
else
  generate=true
fi

if [[ "${generate:-false}" == "true" ]]; then
  echo "▶ Generating .env ..."
  MASTER_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(64))")
  KDF_SALT=$(python3 -c "import secrets; print(secrets.token_hex(32))")
  JWT_SECRET=$(python3 -c "import secrets; print(secrets.token_urlsafe(64))")
  ADMIN_PASS=$(python3 -c "import secrets; print(secrets.token_urlsafe(24))")

  cat > "$ENV_FILE" <<EOF
APP_ENV=development
APP_DEBUG=true
APP_HOST=0.0.0.0
APP_PORT=8000

VAULT_MASTER_KEY=${MASTER_KEY}
VAULT_KDF_SALT=${KDF_SALT}

JWT_SECRET_KEY=${JWT_SECRET}
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=60

DATABASE_URL=postgresql+psycopg://vault:vault@localhost:5432/vault

LOG_LEVEL=INFO
LOG_FORMAT=json

BOOTSTRAP_ADMIN_EMAIL=admin@example.com
BOOTSTRAP_ADMIN_PASSWORD=${ADMIN_PASS}
EOF
  chmod 600 "$ENV_FILE"
  echo "✓ .env written (chmod 600)"
  echo "  Admin password: ${ADMIN_PASS}"
fi

echo "▶ Starting docker compose ..."
cd "$PROJECT_ROOT"
docker compose up -d

echo ""
echo "✓ Vault is starting."
echo "  API:    http://localhost:8000"
echo "  Docs:   http://localhost:8000/docs"
echo "  Health: http://localhost:8000/health"
echo ""
echo "  Login:  vault login"
