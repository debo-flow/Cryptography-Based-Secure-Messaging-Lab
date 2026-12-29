"""OWASP 2026 compliant KDFs (Argon2id, Scrypt, PBKDF2-FIPS, HKDF-SHA256) and HMAC."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from secure_messaging_lab.exceptions import AuthenticationError, ValidationError


@dataclass(frozen=True)
class Argon2Profile:
    """OWASP Password Storage Cheat Sheet equivalent Argon2id configuration row."""

    memory_cost_kib: int
    iterations: int
    lanes: int = 1
    key_len: int = 32


# Verified OWASP 2026 equivalent configurations (never mix columns across rows).
OWASP_ARGON2ID_BASELINE = Argon2Profile(memory_cost_kib=47_104, iterations=1, lanes=1)
OWASP_ARGON2ID_CONSTRAINED = Argon2Profile(memory_cost_kib=19_456, iterations=2, lanes=1)
PBKDF2_SHA256_FIPS_ITERATIONS = 600_000


def normalize_passphrase(passphrase: str) -> bytes:
    """Normalize credential via Unicode NFKC before UTF-8 encoding for cross-platform consistency."""
    if not isinstance(passphrase, str) or not passphrase:
        raise ValidationError("Passphrase must be a non-empty string")
    return unicodedata.normalize("NFKC", passphrase).encode("utf-8")


def generate_salt(length: int = 16) -> bytes:
    if length < 16:
        raise ValidationError("Salt length must be at least 16 bytes (128 bits)")
    return secrets.token_bytes(length)


def derive_key_argon2id(
    passphrase: str,
    salt: bytes,
    profile: Argon2Profile = OWASP_ARGON2ID_BASELINE,
    *,
    ad: bytes | None = None,
) -> bytes:
    if len(salt) < 16:
        raise ValidationError("Argon2id salt must be at least 16 bytes")
    kdf = Argon2id(
        salt=salt,
        length=profile.key_len,
        iterations=profile.iterations,
        lanes=profile.lanes,
        memory_cost=profile.memory_cost_kib,
        ad=ad,
    )
    return kdf.derive(normalize_passphrase(passphrase))


def hash_password_phc(
    passphrase: str,
    profile: Argon2Profile = OWASP_ARGON2ID_BASELINE,
) -> str:
    """Produce a standard PHC-encoded Argon2id string for authentication storage."""
    kdf = Argon2id(
        salt=generate_salt(16),
        length=profile.key_len,
        iterations=profile.iterations,
        lanes=profile.lanes,
        memory_cost=profile.memory_cost_kib,
    )
    return kdf.derive_phc_encoded(normalize_passphrase(passphrase))


def verify_password_phc(passphrase: str, phc_encoded: str) -> bool:
    """Constant-time verification against a stored PHC-encoded Argon2id hash."""
    try:
        Argon2id.verify_phc_encoded(normalize_passphrase(passphrase), phc_encoded)
        return True
    except (InvalidKey, ValueError):
        return False


def derive_key_scrypt(passphrase: str, salt: bytes, length: int = 32) -> bytes:
    """OWASP fallback Scrypt derivation (N=2^17, r=8, p=1)."""
    if len(salt) < 16:
        raise ValidationError("Scrypt salt must be at least 16 bytes")
    return Scrypt(salt=salt, length=length, n=1 << 17, r=8, p=1).derive(
        normalize_passphrase(passphrase)
    )


def derive_key_pbkdf2_fips(
    passphrase: str,
    salt: bytes,
    length: int = 32,
    iterations: int = PBKDF2_SHA256_FIPS_ITERATIONS,
) -> bytes:
    """FIPS-140 compliant PBKDF2-HMAC-SHA256 enforcing >=600,000 iterations."""
    if len(salt) < 16:
        raise ValidationError("PBKDF2 salt must be at least 16 bytes")
    if iterations < PBKDF2_SHA256_FIPS_ITERATIONS:
        raise ValidationError(
            f"PBKDF2-HMAC-SHA256 requires >= {PBKDF2_SHA256_FIPS_ITERATIONS} iterations"
        )
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(normalize_passphrase(passphrase))


def hkdf_sha256(ikm: bytes, length: int, info: bytes, salt: bytes | None = None) -> bytes:
    """RFC 5869 HKDF-SHA256 with mandatory non-empty domain separation info."""
    if not info:
        raise ValidationError("HKDF info context must be non-empty for domain separation")
    if not (1 <= length <= 255 * 32):
        raise ValidationError("Requested HKDF length out of RFC 5869 bounds")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    if len(key) < 16:
        raise ValidationError("HMAC key should be at least 16 bytes")
    return hmac.new(key, message, hashlib.sha256).digest()


def verify_hmac_sha256(key: bytes, message: bytes, expected_tag: bytes) -> None:
    computed = hmac_sha256(key, message)
    if not hmac.compare_digest(computed, expected_tag):
        raise AuthenticationError("HMAC-SHA256 verification failed")
