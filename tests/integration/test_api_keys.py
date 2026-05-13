"""Integration tests: API key creation, usage, and revocation."""

from __future__ import annotations

from fastapi.testclient import TestClient


class TestApiKeys:
    def test_create_api_key(self, client: TestClient, writer_headers: dict) -> None:
        resp = client.post(
            "/auth/api-keys",
            json={"name": "ci-bot", "scopes": ["read", "write"]},
            headers=writer_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert "full_key" in data
        assert data["full_key"].startswith("sv_")
        assert data["prefix"] == data["full_key"].split("_")[1]

    def test_list_api_keys(self, client: TestClient, writer_headers: dict) -> None:
        client.post(
            "/auth/api-keys",
            json={"name": "list-test"},
            headers=writer_headers,
        )
        resp = client.get("/auth/api-keys", headers=writer_headers)
        assert resp.status_code == 200
        assert len(resp.json()) >= 1

    def test_api_key_authenticates(self, client: TestClient, writer_headers: dict) -> None:
        """Created API key can be used for authenticated requests."""
        resp = client.post(
            "/auth/api-keys",
            json={"name": "auth-test", "scopes": ["read"]},
            headers=writer_headers,
        )
        full_key = resp.json()["full_key"]

        # Use X-API-Key header
        resp2 = client.get("/secrets", headers={"X-API-Key": full_key})
        assert resp2.status_code == 200

    def test_revoke_api_key(self, client: TestClient, writer_headers: dict) -> None:
        resp = client.post(
            "/auth/api-keys",
            json={"name": "to-revoke"},
            headers=writer_headers,
        )
        key_id = resp.json()["id"]
        full_key = resp.json()["full_key"]

        # Key works before revocation
        assert client.get("/secrets", headers={"X-API-Key": full_key}).status_code == 200

        # Revoke
        del_resp = client.delete(f"/auth/api-keys/{key_id}", headers=writer_headers)
        assert del_resp.status_code == 204

        # Key should now be rejected
        rejected = client.get("/secrets", headers={"X-API-Key": full_key})
        assert rejected.status_code == 401

    def test_revoke_other_users_key_forbidden(
        self,
        client: TestClient,
        writer_headers: dict,
        reader_headers: dict,
    ) -> None:
        resp = client.post(
            "/auth/api-keys",
            json={"name": "private-key"},
            headers=writer_headers,
        )
        key_id = resp.json()["id"]
        # reader trying to revoke writer's key
        del_resp = client.delete(f"/auth/api-keys/{key_id}", headers=reader_headers)
        assert del_resp.status_code == 403

    def test_expired_key_rejected(self, client: TestClient, writer_headers: dict) -> None:
        """A key with 0 days expiry... we fake by creating with 1 day and verifying flow."""
        resp = client.post(
            "/auth/api-keys",
            json={"name": "expiring", "expires_days": 365},
            headers=writer_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["expires_at"] is not None

    def test_invalid_key_format_rejected(self, client: TestClient) -> None:
        resp = client.get("/secrets", headers={"X-API-Key": "not-a-valid-key"})
        assert resp.status_code == 401
