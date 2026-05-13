"""Unit tests for AES-256-GCM crypto primitives."""

from __future__ import annotations

import os

import pytest

from secrets_vault.core.crypto import (
    ENVELOPE_VERSION,
    KEY_SIZE,
    CryptoError,
    Envelope,
    TamperError,
    build_aad,
    decrypt,
    decrypt_str,
    derive_key,
    encrypt,
    encrypt_str,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MASTER_KEY = "test-master-key-for-unit-tests-only"
SALT = bytes.fromhex("a" * 64)
PLAINTEXT = b"super secret value"
AAD = b"v=1;id=00000000-0000-0000-0000-000000000001"


@pytest.fixture(scope="module")
def fixed_dek() -> bytes:
    return derive_key(MASTER_KEY, SALT)


# ---------------------------------------------------------------------------
# derive_key
# ---------------------------------------------------------------------------


class TestDeriveKey:
    def test_reproducible(self) -> None:
        """Same inputs must produce the same key."""
        k1 = derive_key(MASTER_KEY, SALT)
        k2 = derive_key(MASTER_KEY, SALT)
        assert k1 == k2

    def test_output_length(self) -> None:
        k = derive_key(MASTER_KEY, SALT)
        assert len(k) == KEY_SIZE

    def test_different_keys_for_different_masters(self) -> None:
        k1 = derive_key("master-a", SALT)
        k2 = derive_key("master-b", SALT)
        assert k1 != k2

    def test_bytes_master_key(self) -> None:
        k = derive_key(MASTER_KEY.encode(), SALT)
        assert len(k) == KEY_SIZE

    def test_short_salt_raises(self) -> None:
        with pytest.raises(CryptoError, match="salt"):
            derive_key(MASTER_KEY, b"short")


# ---------------------------------------------------------------------------
# encrypt / decrypt
# ---------------------------------------------------------------------------


class TestEncryptDecrypt:
    def test_round_trip(self, fixed_dek: bytes) -> None:
        blob = encrypt(PLAINTEXT, fixed_dek, aad=AAD)
        result = decrypt(blob, fixed_dek, aad=AAD)
        assert result == PLAINTEXT

    def test_different_nonce_each_time(self, fixed_dek: bytes) -> None:
        b1 = encrypt(PLAINTEXT, fixed_dek)
        b2 = encrypt(PLAINTEXT, fixed_dek)
        assert b1 != b2  # nonces differ

    def test_tamper_ciphertext_raises(self, fixed_dek: bytes) -> None:
        blob = bytearray(encrypt(PLAINTEXT, fixed_dek, aad=AAD))
        blob[-1] ^= 0xFF  # flip last byte
        with pytest.raises(TamperError):
            decrypt(bytes(blob), fixed_dek, aad=AAD)

    def test_tamper_nonce_raises(self, fixed_dek: bytes) -> None:
        blob = bytearray(encrypt(PLAINTEXT, fixed_dek, aad=AAD))
        blob[2] ^= 0xFF  # flip a nonce byte
        with pytest.raises(TamperError):
            decrypt(bytes(blob), fixed_dek, aad=AAD)

    def test_wrong_aad_raises(self, fixed_dek: bytes) -> None:
        blob = encrypt(PLAINTEXT, fixed_dek, aad=AAD)
        with pytest.raises(TamperError):
            decrypt(blob, fixed_dek, aad=b"wrong-aad")

    def test_wrong_dek_raises(self, fixed_dek: bytes) -> None:
        blob = encrypt(PLAINTEXT, fixed_dek)
        wrong_dek = os.urandom(KEY_SIZE)
        with pytest.raises(TamperError):
            decrypt(blob, wrong_dek)

    def test_dek_wrong_size_encrypt_raises(self) -> None:
        with pytest.raises(CryptoError, match="DEK"):
            encrypt(PLAINTEXT, b"tooshort")

    def test_dek_wrong_size_decrypt_raises(self) -> None:
        with pytest.raises(CryptoError, match="DEK"):
            decrypt(b"\x01" + b"\x00" * 28, b"tooshort")

    def test_empty_plaintext(self, fixed_dek: bytes) -> None:
        blob = encrypt(b"", fixed_dek)
        assert decrypt(blob, fixed_dek) == b""

    def test_no_aad_round_trip(self, fixed_dek: bytes) -> None:
        blob = encrypt(PLAINTEXT, fixed_dek)
        assert decrypt(blob, fixed_dek) == PLAINTEXT


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


class TestEnvelope:
    def test_too_short_raises(self) -> None:
        with pytest.raises(CryptoError, match="too short"):
            Envelope.from_bytes(b"\x01" + b"\x00" * 10)

    def test_round_trip(self, fixed_dek: bytes) -> None:
        blob = encrypt(PLAINTEXT, fixed_dek)
        env = Envelope.from_bytes(blob)
        assert env.version == ENVELOPE_VERSION
        assert len(env.nonce) == 12
        assert env.to_bytes() == blob

    def test_unsupported_version_decrypt_raises(self, fixed_dek: bytes) -> None:
        blob = bytearray(encrypt(PLAINTEXT, fixed_dek))
        blob[0] = 0xFF  # invalid version byte
        with pytest.raises(CryptoError, match="version"):
            decrypt(bytes(blob), fixed_dek)


# ---------------------------------------------------------------------------
# String helpers
# ---------------------------------------------------------------------------


class TestStringHelpers:
    def test_encrypt_decrypt_str(self, fixed_dek: bytes) -> None:
        blob = encrypt_str("hello world", fixed_dek)
        assert decrypt_str(blob, fixed_dek) == "hello world"

    def test_build_aad(self) -> None:
        aad = build_aad("test-id", 3)
        assert aad == b"v=3;id=test-id"
