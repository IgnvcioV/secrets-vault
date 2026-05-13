"""Integration tests: full secret lifecycle via the REST API."""

from __future__ import annotations

from fastapi.testclient import TestClient


class TestSecretsLifecycle:
    """Full create → read → update → rotate → versions → delete flow."""

    def test_create_secret_writer(self, client: TestClient, writer_headers: dict) -> None:
        resp = client.post(
            "/secrets",
            json={"name": "DB_PASSWORD", "value": "hunter2", "description": "Database password"},
            headers=writer_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["name"] == "DB_PASSWORD"
        assert data["current_version"] == 1
        assert "value" not in data  # never in metadata

    def test_create_secret_reader_forbidden(self, client: TestClient, reader_headers: dict) -> None:
        resp = client.post(
            "/secrets",
            json={"name": "SHOULD_FAIL", "value": "x"},
            headers=reader_headers,
        )
        assert resp.status_code == 403

    def test_create_duplicate_409(self, client: TestClient, writer_headers: dict) -> None:
        client.post("/secrets", json={"name": "DUPLICATE", "value": "v1"}, headers=writer_headers)
        resp = client.post(
            "/secrets", json={"name": "DUPLICATE", "value": "v2"}, headers=writer_headers
        )
        assert resp.status_code == 409

    def test_get_secret_reader(
        self, client: TestClient, writer_headers: dict, reader_headers: dict
    ) -> None:
        client.post(
            "/secrets",
            json={"name": "API_KEY", "value": "secret-api-key"},
            headers=writer_headers,
        )
        resp = client.get("/secrets/API_KEY", headers=reader_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["value"] == "secret-api-key"
        assert data["version"] == 1

    def test_get_nonexistent_404(self, client: TestClient, reader_headers: dict) -> None:
        resp = client.get("/secrets/DOES_NOT_EXIST", headers=reader_headers)
        assert resp.status_code == 404

    def test_list_secrets(
        self, client: TestClient, writer_headers: dict, reader_headers: dict
    ) -> None:
        client.post("/secrets", json={"name": "LIST_ME", "value": "v"}, headers=writer_headers)
        resp = client.get("/secrets", headers=reader_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data
        assert data["total"] >= 1

    def test_update_secret_bumps_version(self, client: TestClient, writer_headers: dict) -> None:
        client.post(
            "/secrets", json={"name": "TO_UPDATE", "value": "original"}, headers=writer_headers
        )
        resp = client.put("/secrets/TO_UPDATE", json={"value": "updated"}, headers=writer_headers)
        assert resp.status_code == 200
        assert resp.json()["current_version"] == 2

    def test_update_reflects_new_value(
        self, client: TestClient, writer_headers: dict, reader_headers: dict
    ) -> None:
        client.post("/secrets", json={"name": "TO_UPDATE2", "value": "old"}, headers=writer_headers)
        client.put("/secrets/TO_UPDATE2", json={"value": "new"}, headers=writer_headers)
        resp = client.get("/secrets/TO_UPDATE2", headers=reader_headers)
        assert resp.json()["value"] == "new"

    def test_rotate_secret(self, client: TestClient, writer_headers: dict) -> None:
        client.post("/secrets", json={"name": "TO_ROTATE", "value": "v1"}, headers=writer_headers)
        resp = client.post(
            "/secrets/TO_ROTATE/rotate",
            json={"value": "v2", "reason": "scheduled rotation"},
            headers=writer_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["current_version"] == 2

    def test_get_versions(
        self, client: TestClient, writer_headers: dict, reader_headers: dict
    ) -> None:
        client.post("/secrets", json={"name": "VERSIONED", "value": "v1"}, headers=writer_headers)
        client.put("/secrets/VERSIONED", json={"value": "v2"}, headers=writer_headers)
        client.put("/secrets/VERSIONED", json={"value": "v3"}, headers=writer_headers)

        resp = client.get("/secrets/VERSIONED/versions", headers=reader_headers)
        assert resp.status_code == 200
        versions = resp.json()
        assert len(versions) == 3
        assert [v["version"] for v in versions] == [1, 2, 3]

    def test_delete_secret_admin_only(
        self, client: TestClient, writer_headers: dict, auth_headers: dict
    ) -> None:
        client.post("/secrets", json={"name": "TO_DELETE", "value": "x"}, headers=writer_headers)
        # writer cannot delete
        resp = client.delete("/secrets/TO_DELETE", headers=writer_headers)
        assert resp.status_code == 403
        # admin can delete
        resp = client.delete("/secrets/TO_DELETE", headers=auth_headers)
        assert resp.status_code == 204

    def test_deleted_secret_not_found(
        self, client: TestClient, writer_headers: dict, auth_headers: dict, reader_headers: dict
    ) -> None:
        client.post("/secrets", json={"name": "GONE", "value": "x"}, headers=writer_headers)
        client.delete("/secrets/GONE", headers=auth_headers)
        resp = client.get("/secrets/GONE", headers=reader_headers)
        assert resp.status_code == 404

    def test_unauthenticated_rejected(self, client: TestClient) -> None:
        resp = client.get("/secrets")
        assert resp.status_code == 401
