"""Authenticated encryption for secret values.

Design choices
--------------
* **AES-256-GCM** — Authenticated Encryption with Associated Data (AEAD).
  Confidentiality + integrity in a single primitive, FIPS-approved,
  widely audited, and the recommended default for new systems.
* **Argon2id** KDF derives the 32-byte Data Encryption Key (DEK) from the
  operator-supplied master key plus a per-deployment salt. Argon2 is
  memory-hard, defeating GPU/ASIC attacks against weaker master keys.
* **96-bit nonces** generated with `os.urandom` for every encryption. NEVER
  reuse a nonce with the same key — birthday bound is ~2^32 messages, far
  beyond any realistic vault workload but we randomize per-operation anyway.
* **Associated Data (AAD)** carries the secret's identifier and version so
  ciphertext cannot be silently swapped between records by a DB attacker.
* **Versioned envelope** — every ciphertext is prefixed with a 1-byte format
  version so we can rotate algorithms in the future without breaking reads.

Envelope format
---------------
    [1 byte version=0x01] [12 bytes nonce] [N bytes ciphertext+tag]

We never store the DEK; it is derived at runtime from the master key. Rotating
the master key requires re-encrypting all values (see `rotate_master_key`).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

ENVELOPE_VERSION: int = 0x01
NONCE_SIZE: int = 12  # 96 bits, GCM recommended
KEY_SIZE: int = 32  # 256 bits

# Argon2id parameters tuned for "server with modest CPU".
# These are deliberately moderate so KDF runs in <100ms on commodity hardware.
# Bump time_cost and memory_cost for higher-value deployments.
ARGON2_TIME_COST: int = 3
ARGON2_MEMORY_COST: int = 64 * 1024  # 64 MiB
ARGON2_PARALLELISM: int = 2


class CryptoError(Exception):
    """Raised when an encryption or decryption operation fails."""


class TamperError(CryptoError):
    """Raised when authenticated decryption detects tampered ciphertext."""


# --------------------------------------------------------------------------- #
# Key derivation
# --------------------------------------------------------------------------- #


def derive_key(master_key: str | bytes, salt: bytes) -> bytes:
    """Derive a 32-byte DEK from the master key using Argon2id.

    Parameters
    ----------
    master_key:
        Operator-supplied master secret. Treated as opaque bytes.
    salt:
        Per-deployment salt. Must be at least 16 bytes. The same salt must be
        used for the lifetime of the deployment, otherwise existing ciphertexts
        become undecryptable.

    Returns
    -------
    32-byte AES-256 key.
    """
    if len(salt) < 16:
        raise CryptoError("KDF salt must be at least 16 bytes")
    secret = master_key.encode("utf-8") if isinstance(master_key, str) else master_key
    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


# --------------------------------------------------------------------------- #
# Encryption / decryption
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Envelope:
    """A decoded ciphertext envelope."""

    version: int
    nonce: bytes
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        return bytes([self.version]) + self.nonce + self.ciphertext

    @classmethod
    def from_bytes(cls, blob: bytes) -> Envelope:
        if len(blob) < 1 + NONCE_SIZE + 16:
            raise CryptoError("envelope too short to contain version+nonce+tag")
        version = blob[0]
        nonce = blob[1 : 1 + NONCE_SIZE]
        ciphertext = blob[1 + NONCE_SIZE :]
        return cls(version=version, nonce=nonce, ciphertext=ciphertext)


def encrypt(plaintext: bytes, dek: bytes, *, aad: bytes = b"") -> bytes:
    """Encrypt `plaintext` with AES-256-GCM under `dek`.

    Parameters
    ----------
    plaintext:
        The raw bytes to protect.
    dek:
        32-byte data encryption key (from `derive_key`).
    aad:
        Additional authenticated data. Not encrypted but bound to the
        ciphertext — typically `f"{secret_id}:{version}".encode()`.

    Returns
    -------
    Self-contained envelope bytes (version || nonce || ciphertext+tag).
    """
    if len(dek) != KEY_SIZE:
        raise CryptoError(f"DEK must be {KEY_SIZE} bytes, got {len(dek)}")
    aesgcm = AESGCM(dek)
    nonce = os.urandom(NONCE_SIZE)
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return Envelope(version=ENVELOPE_VERSION, nonce=nonce, ciphertext=ct).to_bytes()


def decrypt(blob: bytes, dek: bytes, *, aad: bytes = b"") -> bytes:
    """Decrypt an envelope produced by `encrypt`.

    Raises
    ------
    TamperError
        If the ciphertext has been modified or AAD does not match.
    CryptoError
        For malformed envelopes or unsupported versions.
    """
    if len(dek) != KEY_SIZE:
        raise CryptoError(f"DEK must be {KEY_SIZE} bytes, got {len(dek)}")
    env = Envelope.from_bytes(blob)
    if env.version != ENVELOPE_VERSION:
        raise CryptoError(f"unsupported envelope version: {env.version:#x}")
    aesgcm = AESGCM(dek)
    try:
        return aesgcm.decrypt(env.nonce, env.ciphertext, aad)
    except Exception as exc:
        # cryptography raises InvalidTag — normalize to our hierarchy without
        # leaking which exact check failed (timing-safe).
        raise TamperError("authentication failed: ciphertext or AAD tampered") from exc


# --------------------------------------------------------------------------- #
# Convenience helpers
# --------------------------------------------------------------------------- #


def encrypt_str(plaintext: str, dek: bytes, *, aad: bytes = b"") -> bytes:
    """UTF-8 convenience wrapper around `encrypt`."""
    return encrypt(plaintext.encode("utf-8"), dek, aad=aad)


def decrypt_str(blob: bytes, dek: bytes, *, aad: bytes = b"") -> str:
    """UTF-8 convenience wrapper around `decrypt`."""
    return decrypt(blob, dek, aad=aad).decode("utf-8")


def build_aad(secret_id: str, version: int) -> bytes:
    """Canonical AAD for a (secret_id, version) pair."""
    return f"v={version};id={secret_id}".encode()
