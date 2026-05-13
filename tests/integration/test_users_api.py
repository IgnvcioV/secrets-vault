"""Integration tests: user management endpoints."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient


class TestUsersAPI:
    def test_create_user(self, client: TestClient, auth_headers: dict) -> None:
        """Admin can create a new user."""
        resp = client.post(
            "/users",
            json={
                "email": f"new-{uuid.uuid4()}@test.com",
                "password": "StrongPassword1!",
                "role": "reader",
            },
            headers=auth_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["role"] == "reader"
        assert data["is_active"] is True
        assert "password_hash" not in data

    def test_create_user_duplicate_email_409(self, client: TestClient, auth_headers: dict) -> None:
        email = f"dup-{uuid.uuid4()}@test.com"
        client.post(
            "/users",
            json={"email": email, "password": "Pass123!", "role": "reader"},
            headers=auth_headers,
        )
        resp = client.post(
            "/users",
            json={"email": email, "password": "Pass456!", "role": "reader"},
            headers=auth_headers,
        )
        assert resp.status_code == 409

    def test_create_user_writer_forbidden(self, client: TestClient, writer_headers: dict) -> None:
        resp = client.post(
            "/users",
            json={"email": "x@test.com", "password": "Pass123!", "role": "reader"},
            headers=writer_headers,
        )
        assert resp.status_code == 403

    def test_list_users(self, client: TestClient, auth_headers: dict) -> None:
        resp = client.get("/users", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)
        assert len(resp.json()) >= 1

    def test_list_users_writer_forbidden(self, client: TestClient, writer_headers: dict) -> None:
        resp = client.get("/users", headers=writer_headers)
        assert resp.status_code == 403

    def test_update_user_role(
        self,
        client: TestClient,
        auth_headers: dict,
        reader_user: object,
    ) -> None:

        user = reader_user  # type: ignore[assignment]
        resp = client.patch(
            f"/users/{user.id}",
            json={"role": "writer"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["role"] == "writer"

    def test_update_user_deactivate(
        self,
        client: TestClient,
        auth_headers: dict,
        writer_user: object,
    ) -> None:
        user = writer_user  # type: ignore[assignment]
        resp = client.patch(
            f"/users/{user.id}",
            json={"is_active": False},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["is_active"] is False

    def test_update_nonexistent_user_404(self, client: TestClient, auth_headers: dict) -> None:
        fake_id = uuid.uuid4()
        resp = client.patch(
            f"/users/{fake_id}",
            json={"role": "writer"},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_health_endpoint(self, client: TestClient) -> None:
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_ready_endpoint(self, client: TestClient) -> None:
        resp = client.get("/ready")
        assert resp.status_code == 200
