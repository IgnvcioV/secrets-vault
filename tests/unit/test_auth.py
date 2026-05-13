"""Unit tests for authentication helpers."""

from __future__ import annotations

from datetime import UTC

import pytest

from secrets_vault.core.auth import (
    create_access_token,
    decode_access_token,
    generate_api_key,
    hash_password,
    verify_api_key,
    verify_password,
)

SECRET = "test-jwt-secret-that-is-long-enough-for-tests-xxx"


class TestPasswordHashing:
    def test_hash_verify_success(self) -> None:
        h = hash_password("MyPassword123!")
        assert verify_password("MyPassword123!", h)

    def test_wrong_password_fails(self) -> None:
        h = hash_password("MyPassword123!")
        assert not verify_password("WrongPassword!", h)

    def test_different_hashes_same_password(self) -> None:
        """bcrypt uses random salt — same plaintext → different hash."""
        h1 = hash_password("pass")
        h2 = hash_password("pass")
        assert h1 != h2

    def test_hash_is_string(self) -> None:
        h = hash_password("test")
        assert isinstance(h, str)
        assert h.startswith("$2b$") or h.startswith("$2a$")  # bcrypt identifier


class TestJWT:
    def test_round_trip(self) -> None:
        token = create_access_token("user-123", ["admin"], secret_key=SECRET)
        payload = decode_access_token(token, secret_key=SECRET)
        assert payload.sub == "user-123"
        assert "admin" in payload.scopes

    def test_empty_scopes(self) -> None:
        token = create_access_token("user-456", [], secret_key=SECRET)
        payload = decode_access_token(token, secret_key=SECRET)
        assert payload.scopes == []

    def test_invalid_token_raises(self) -> None:
        with pytest.raises(ValueError, match="Invalid token"):
            decode_access_token("not.a.token", secret_key=SECRET)

    def test_wrong_secret_raises(self) -> None:
        token = create_access_token("user-789", [], secret_key=SECRET)
        with pytest.raises(ValueError):
            decode_access_token(token, secret_key="wrong-secret-xxx")

    def test_expired_token_raises(self) -> None:
        token = create_access_token("user-abc", [], secret_key=SECRET, expire_minutes=-1)
        with pytest.raises(ValueError):
            decode_access_token(token, secret_key=SECRET)

    def test_expiry_in_payload(self) -> None:
        token = create_access_token("user-def", [], secret_key=SECRET, expire_minutes=30)
        payload = decode_access_token(token, secret_key=SECRET)
        # exp should be ~30 minutes from now
        from datetime import datetime

        now = datetime.now(UTC)
        diff = (payload.exp - now).total_seconds()
        assert 1700 < diff < 1810  # ~30 minutes ± slack

    def test_missing_sub_raises(self) -> None:
        from jose import jwt

        token = jwt.encode({"scopes": []}, SECRET, algorithm="HS256")
        with pytest.raises(ValueError, match="sub"):
            decode_access_token(token, secret_key=SECRET)


class TestApiKeyGeneration:
    def test_format(self) -> None:
        full_key, prefix, _key_hash = generate_api_key()
        parts = full_key.split("_")
        assert parts[0] == "sv"
        assert parts[1] == prefix
        assert len(prefix) == 8

    def test_unique(self) -> None:
        k1, _, _ = generate_api_key()
        k2, _, _ = generate_api_key()
        assert k1 != k2

    def test_verify_success(self) -> None:
        full_key, _, key_hash = generate_api_key()
        assert verify_api_key(full_key, key_hash)

    def test_verify_wrong_key_fails(self) -> None:
        _, _, key_hash = generate_api_key()
        assert not verify_api_key("sv_wrongkey_xxx", key_hash)

    def test_hash_length_reasonable(self) -> None:
        _, _, key_hash = generate_api_key()
        assert len(key_hash) > 30  # bcrypt hash
