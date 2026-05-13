"""Unit tests for RBAC helpers."""

from __future__ import annotations

import pytest

from secrets_vault.core.rbac import has_at_least, require_min_role, require_role
from secrets_vault.models.user import UserRole


class TestHasAtLeast:
    def test_admin_has_admin(self) -> None:
        assert has_at_least(UserRole.admin, UserRole.admin)

    def test_admin_has_writer(self) -> None:
        assert has_at_least(UserRole.admin, UserRole.writer)

    def test_admin_has_reader(self) -> None:
        assert has_at_least(UserRole.admin, UserRole.reader)

    def test_writer_has_writer(self) -> None:
        assert has_at_least(UserRole.writer, UserRole.writer)

    def test_writer_has_reader(self) -> None:
        assert has_at_least(UserRole.writer, UserRole.reader)

    def test_writer_not_admin(self) -> None:
        assert not has_at_least(UserRole.writer, UserRole.admin)

    def test_reader_not_writer(self) -> None:
        assert not has_at_least(UserRole.reader, UserRole.writer)

    def test_reader_not_admin(self) -> None:
        assert not has_at_least(UserRole.reader, UserRole.admin)


class TestRequireRole:
    def test_match_passes(self) -> None:
        require_role(UserRole.admin, UserRole.admin)  # no exception

    def test_multiple_allowed_passes(self) -> None:
        require_role(UserRole.writer, UserRole.writer, UserRole.admin)

    def test_mismatch_raises(self) -> None:
        with pytest.raises(PermissionError):
            require_role(UserRole.reader, UserRole.admin)

    def test_reader_not_writer(self) -> None:
        with pytest.raises(PermissionError):
            require_role(UserRole.reader, UserRole.writer)


class TestRequireMinRole:
    def test_admin_passes_all(self) -> None:
        require_min_role(UserRole.admin, UserRole.reader)
        require_min_role(UserRole.admin, UserRole.writer)
        require_min_role(UserRole.admin, UserRole.admin)

    def test_reader_fails_writer(self) -> None:
        with pytest.raises(PermissionError):
            require_min_role(UserRole.reader, UserRole.writer)

    def test_writer_passes_reader(self) -> None:
        require_min_role(UserRole.writer, UserRole.reader)

    def test_writer_fails_admin(self) -> None:
        with pytest.raises(PermissionError):
            require_min_role(UserRole.writer, UserRole.admin)
