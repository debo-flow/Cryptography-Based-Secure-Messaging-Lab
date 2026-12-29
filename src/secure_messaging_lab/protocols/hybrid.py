"""ECIES-style Hybrid Encryption: Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM."""

from __future__ import annotations

import hashlib
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secure_messaging_lab.exceptions import AuthenticationError, ValidationError
from secure_messaging_lab.primitives.asymmetric import (
    x25519_public_bytes,
    x25519_safe_exchange,
)
from secure_messaging_lab.primitives.kdf import hkdf_sha256


class HybridX25519AEAD:
    """Single-shot public-key authenticated encryption binding ephemeral & static keys in AAD."""

    VERSION = 1
    INFO = b"CSML-HYBRID-X25519-AES256GCM-v1"

    @classmethod
    def encrypt(cls, recipient_pub_bytes: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
        if len(recipient_pub_bytes) != 32:
            raise ValidationError("Recipient X25519 public key must be 32 bytes")
        eph_priv = X25519PrivateKey.generate()
        eph_pub = x25519_public_bytes(eph_priv)
        shared = x25519_safe_exchange(eph_priv, recipient_pub_bytes)
        salt = hashlib.sha256(eph_pub + recipient_pub_bytes).digest()
        okm = hkdf_sha256(shared, length=44, info=cls.INFO, salt=salt)
        key, nonce = okm[:32], okm[32:44]
        header = struct.pack("!B", cls.VERSION) + eph_pub
        bound_aad = header + recipient_pub_bytes + struct.pack("!I", len(aad)) + aad
        ct = AESGCM(key).encrypt(nonce, plaintext, bound_aad)
        return header + ct

    @classmethod
    def decrypt(cls, recipient_priv: X25519PrivateKey, envelope: bytes, aad: bytes = b"") -> bytes:
        if len(envelope) < 1 + 32 + 16:
            raise AuthenticationError("Hybrid ciphertext envelope truncated")
        if envelope[0] != cls.VERSION:
            raise AuthenticationError("Unsupported hybrid envelope version")
        eph_pub = envelope[1:33]
        ct = envelope[33:]
        recipient_pub_bytes = x25519_public_bytes(recipient_priv)
        shared = x25519_safe_exchange(recipient_priv, eph_pub)
        salt = hashlib.sha256(eph_pub + recipient_pub_bytes).digest()
        okm = hkdf_sha256(shared, length=44, info=cls.INFO, salt=salt)
        key, nonce = okm[:32], okm[32:44]
        bound_aad = envelope[:33] + recipient_pub_bytes + struct.pack("!I", len(aad)) + aad
        try:
            return AESGCM(key).decrypt(nonce, ct, bound_aad)
        except InvalidTag as exc:
            raise AuthenticationError("Hybrid AEAD authentication failed") from exc
