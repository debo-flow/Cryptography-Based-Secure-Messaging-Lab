"""Quarantined educational-only symmetric modes (NEVER use for messaging)."""

from __future__ import annotations

import secrets
import warnings

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from secure_messaging_lab.exceptions import ValidationError


def aes_cbc_educational_demo(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Demonstrates unauthenticated AES-256-CBC (vulnerable to padding oracles)."""
    warnings.warn(
        "EDUCATIONAL ONLY: Unauthenticated AES-CBC lacks integrity protection. "
        "Use AES256GCMEngine or ChaCha20Poly1305Engine in production.",
        UserWarning,
        stacklevel=2,
    )
    if len(key) != 32:
        raise ValidationError("AES-256 requires a 32-byte key")
    iv = secrets.token_bytes(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv, enc.update(padded) + enc.finalize()
