"""Authenticated Encryption with Associated Data (AES-256-GCM & ChaCha20-Poly1305)."""

from __future__ import annotations

import secrets
import struct
from enum import IntEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from secure_messaging_lab.exceptions import (
    AuthenticationError,
    KeyLifecycleError,
    ValidationError,
)


class AEADAlgorithm(IntEnum):
    AES_256_GCM = 1
    CHACHA20_POLY1305 = 2


class _BaseAEADEngine:
    VERSION: int = 1
    ALG_ID: AEADAlgorithm
    KEY_LEN: int = 32
    NONCE_LEN: int = 12
    TAG_LEN: int = 16
    MAX_MESSAGES_PER_KEY: int = 1 << 31

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != self.KEY_LEN:
            raise ValidationError(f"{self.ALG_ID.name} requires a {self.KEY_LEN}-byte key")
        self._key_bytes = bytes(key)
        self._msg_count = 0
        self._cipher: AESGCM | ChaCha20Poly1305 = self._build_cipher(self._key_bytes)

    @classmethod
    def _build_cipher(cls, key: bytes) -> AESGCM | ChaCha20Poly1305:
        raise NotImplementedError

    @classmethod
    def generate_key(cls) -> bytes:
        return secrets.token_bytes(cls.KEY_LEN)

    @property
    def messages_encrypted(self) -> int:
        return self._msg_count

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        if not isinstance(plaintext, (bytes, bytearray)) or not isinstance(aad, (bytes, bytearray)):
            raise ValidationError("plaintext and aad must be bytes")
        if self._msg_count >= self.MAX_MESSAGES_PER_KEY:
            raise KeyLifecycleError("Per-key nonce safety ceiling reached; rotate key immediately")
        nonce = secrets.token_bytes(self.NONCE_LEN)
        header = struct.pack("!BB", self.VERSION, int(self.ALG_ID)) + nonce
        bound_aad = header + struct.pack("!I", len(aad)) + bytes(aad)
        ciphertext = self._cipher.encrypt(nonce, bytes(plaintext), bound_aad)
        self._msg_count += 1
        return header + ciphertext

    def decrypt(self, token: bytes, aad: bytes = b"") -> bytes:
        if not isinstance(token, (bytes, bytearray)) or not isinstance(aad, (bytes, bytearray)):
            raise ValidationError("token and aad must be bytes")
        header_len = 2 + self.NONCE_LEN
        if len(token) < header_len + self.TAG_LEN:
            raise AuthenticationError("Ciphertext envelope truncated or malformed")
        ver, alg = struct.unpack("!BB", token[:2])
        if ver != self.VERSION or alg != int(self.ALG_ID):
            raise AuthenticationError("Unsupported AEAD envelope version or algorithm ID")
        header = bytes(token[:header_len])
        nonce = bytes(token[2:header_len])
        ciphertext = bytes(token[header_len:])
        bound_aad = header + struct.pack("!I", len(aad)) + bytes(aad)
        try:
            return self._cipher.decrypt(nonce, ciphertext, bound_aad)
        except InvalidTag as exc:
            raise AuthenticationError("AEAD authentication failed") from exc


class AES256GCMEngine(_BaseAEADEngine):
    """NIST SP 800-38D AES-256-GCM with versioned authenticated envelope."""

    ALG_ID = AEADAlgorithm.AES_256_GCM

    @classmethod
    def _build_cipher(cls, key: bytes) -> AESGCM:
        return AESGCM(key)


class ChaCha20Poly1305Engine(_BaseAEADEngine):
    """RFC 8439 ChaCha20-Poly1305 with versioned authenticated envelope."""

    ALG_ID = AEADAlgorithm.CHACHA20_POLY1305

    @classmethod
    def _build_cipher(cls, key: bytes) -> ChaCha20Poly1305:
        return ChaCha20Poly1305(key)
