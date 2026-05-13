"""Integration tests: audit log generation."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from secrets_vault.core.audit_service import AuditService
from secrets_vault.models.audit import AuditAction


class TestAuditGeneration:
    """Verify that actions generate the correct audit events."""

    def test_login_success_logged(
        self, client: TestClient, admin_user: object, db_session: Session
    ) -> None:

        user = admin_user  # type: ignore[assignment]
        resp = client.post(
            "/auth/login",
            json={"email": user.email, "password": "AdminPass123!"},
        )
        assert resp.status_code == 200

        audit = AuditService(db_session)
        events = audit.query(action=AuditAction.login_success.value)
        assert any(str(e.resource_id) == str(user.id) for e in events)

    def test_login_failure_logged(
        self, client: TestClient, admin_user: object, db_session: Session
    ) -> None:

        user = admin_user  # type: ignore[assignment]
        client.post("/auth/login", json={"email": user.email, "password": "WRONG"})

        audit = AuditService(db_session)
        events = audit.query(action=AuditAction.login_failed.value)
        assert any(str(e.resource_id) == user.email for e in events)

    def test_secret_create_logged(
        self, client: TestClient, writer_headers: dict, db_session: Session
    ) -> None:
        client.post(
            "/secrets",
            json={"name": "AUDIT_TEST", "value": "sensitive"},
            headers=writer_headers,
        )
        audit = AuditService(db_session)
        events = audit.query(action=AuditAction.secret_create.value)
        assert any(e.resource_id == "AUDIT_TEST" for e in events)

    def test_secret_read_logged(
        self,
        client: TestClient,
        writer_headers: dict,
        reader_headers: dict,
        db_session: Session,
    ) -> None:
        client.post("/secrets", json={"name": "AUDIT_READ", "value": "x"}, headers=writer_headers)
        client.get("/secrets/AUDIT_READ", headers=reader_headers)

        audit = AuditService(db_session)
        events = audit.query(action=AuditAction.secret_read.value)
        assert any(e.resource_id == "AUDIT_READ" for e in events)

    def test_secret_delete_logged(
        self, client: TestClient, writer_headers: dict, auth_headers: dict, db_session: Session
    ) -> None:
        client.post("/secrets", json={"name": "AUDIT_DEL", "value": "x"}, headers=writer_headers)
        client.delete("/secrets/AUDIT_DEL", headers=auth_headers)

        audit = AuditService(db_session)
        events = audit.query(action=AuditAction.secret_delete.value)
        assert any(e.resource_id == "AUDIT_DEL" for e in events)

    def test_audit_query_endpoint(
        self, client: TestClient, writer_headers: dict, auth_headers: dict
    ) -> None:
        client.post("/secrets", json={"name": "AUDIT_QUERY", "value": "x"}, headers=writer_headers)
        resp = client.get("/audit", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data

    def test_audit_requires_admin(self, client: TestClient, writer_headers: dict) -> None:
        resp = client.get("/audit", headers=writer_headers)
        assert resp.status_code == 403

    def test_audit_filter_by_action(self, client: TestClient, auth_headers: dict) -> None:
        resp = client.get(
            "/audit?action=secret.create&limit=10",
            headers=auth_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        for item in data["items"]:
            assert item["action"] == "secret.create"
