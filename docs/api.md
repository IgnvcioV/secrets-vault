# API Reference

The full interactive API reference is available at `/docs` (Swagger UI) or `/redoc` when the server is running in development mode.

**Base URL:** `http://localhost:8000`

---

## Authentication

All endpoints except `/health`, `/ready`, and `POST /auth/login` require authentication.

### Bearer JWT

```
Authorization: Bearer <token>
```

Obtain a token via `POST /auth/login`.

### API Key

```
X-API-Key: sv_<prefix>_<random>
```

Obtain a key via `POST /auth/api-keys` (writer or admin required).

---

## Endpoints

### Health

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | None | Liveness probe — returns `{"status":"ok"}` |
| GET | `/ready` | None | Readiness probe — verifies DB connectivity |

### Authentication

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/auth/login` | None | Login with email+password, receive JWT |
| POST | `/auth/api-keys` | writer+ | Create an API key |
| GET | `/auth/api-keys` | any | List your own API keys |
| DELETE | `/auth/api-keys/{id}` | owner or admin | Revoke an API key |

### Secrets

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/secrets` | writer+ | Create a secret |
| GET | `/secrets` | reader+ | List secrets (paginated, no values) |
| GET | `/secrets/{name}` | reader+ | Get secret with decrypted value |
| PUT | `/secrets/{name}` | writer+ | Update value (creates new version) |
| POST | `/secrets/{name}/rotate` | writer+ | Rotate value with optional reason |
| DELETE | `/secrets/{name}` | admin | Soft-delete secret |
| GET | `/secrets/{name}/versions` | reader+ | Version history (no values) |

### Users

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/users` | admin | Create a user |
| GET | `/users` | admin | List all users |
| PATCH | `/users/{id}` | admin | Update role or active status |

### Audit

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/audit` | admin | Query audit events with filters |

**Audit query parameters:**
- `actor_id` — UUID filter
- `action` — exact action string (e.g. `secret.read`)
- `resource_type` — e.g. `secret`
- `since` / `until` — ISO 8601 datetime
- `limit` / `offset` — pagination

---

## Common Response Codes

| Code | Meaning |
|------|---------|
| 200 | Success |
| 201 | Resource created |
| 204 | Success, no content (delete) |
| 400 | Validation error |
| 401 | Authentication required or invalid |
| 403 | Insufficient permissions |
| 404 | Resource not found |
| 409 | Conflict (e.g. duplicate secret name) |
| 500 | Internal server error (details never exposed) |

---

## Pagination

List endpoints accept `?limit=50&offset=0`. Response includes:
```json
{
  "items": [...],
  "total": 100,
  "limit": 50,
  "offset": 0
}
```
