"""Safe asymmetric primitives: X25519, Ed25519, prime-curve ECDSA, and RSA-3072+."""

from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from secure_messaging_lab.exceptions import AuthenticationError, ProtocolError, ValidationError


def x25519_public_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def x25519_safe_exchange(priv: X25519PrivateKey, peer_pub_bytes: bytes) -> bytes:
    """Perform X25519 ECDH and reject low-order points yielding all-zero secrets (RFC 7748)."""
    if len(peer_pub_bytes) != 32:
        raise ValidationError("X25519 public key must be exactly 32 bytes")
    try:
        peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared = priv.exchange(peer_pub)
    except ValueError as exc:
        raise ProtocolError("Rejected malformed or invalid X25519 public key") from exc
    if hmac.compare_digest(shared, b"\x00" * 32):
        raise ProtocolError("Rejected low-order X25519 public key (all-zero shared secret)")
    return shared


@dataclass(frozen=True)
class IdentityKeyPair:
    """Dedicated Ed25519 signing identity (never reuse raw seed for X25519)."""

    user_id: str
    signing_private: Ed25519PrivateKey

    @classmethod
    def generate(cls, user_id: str) -> IdentityKeyPair:
        if not user_id.strip():
            raise ValidationError("user_id must be non-empty")
        return cls(user_id=user_id, signing_private=Ed25519PrivateKey.generate())

    @property
    def signing_public_bytes(self) -> bytes:
        return self.signing_private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> bytes:
        return self.signing_private.sign(message)

    @staticmethod
    def verify(public_bytes: bytes, signature: bytes, message: bytes) -> None:
        if len(public_bytes) != 32 or len(signature) != 64:
            raise AuthenticationError("Invalid Ed25519 public key or signature length")
        try:
            Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, message)
        except (InvalidSignature, ValueError) as exc:
            raise AuthenticationError("Ed25519 signature verification failed") from exc


class PrimeCurveECDSA:
    """NIST prime-curve ECDSA (P-256 / P-384 only; binary SECT* curves forbidden)."""

    ALLOWED_CURVES: dict[str, Callable[[], ec.EllipticCurve]] = {
        "P-256": ec.SECP256R1,
        "P-384": ec.SECP384R1,
    }

    @classmethod
    def generate(cls, curve_name: str = "P-256") -> ec.EllipticCurvePrivateKey:
        curve_factory = cls.ALLOWED_CURVES.get(curve_name)
        if curve_factory is None:
            raise ValidationError(f"Unsupported or disallowed curve: {curve_name}")
        return ec.generate_private_key(curve_factory())

    @staticmethod
    def sign(priv: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
        return priv.sign(message, ec.ECDSA(hashes.SHA256()))

    @staticmethod
    def verify(pub: ec.EllipticCurvePublicKey, signature: bytes, message: bytes) -> None:
        try:
            pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            raise AuthenticationError("ECDSA signature verification failed") from exc


class RSA3072Engine:
    """Hardened RSA (>=3072-bit) enforcing OAEP-SHA256, PSS-SHA256, and encrypted PKCS#8 PEM."""

    MIN_KEY_SIZE = 3072

    @classmethod
    def generate(cls, key_size: int = 3072) -> rsa.RSAPrivateKey:
        if key_size < cls.MIN_KEY_SIZE:
            raise ValidationError(f"RSA key_size must be >= {cls.MIN_KEY_SIZE} bits")
        return rsa.generate_private_key(public_exponent=65537, key_size=key_size)

    @staticmethod
    def encrypt_oaep(pub: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
        return pub.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def decrypt_oaep(priv: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
        try:
            return priv.decrypt(
                ciphertext,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except ValueError as exc:
            raise AuthenticationError("RSA-OAEP decryption failed") from exc

    @staticmethod
    def sign_pss(priv: rsa.RSAPrivateKey, message: bytes) -> bytes:
        return priv.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

    @staticmethod
    def verify_pss(pub: rsa.RSAPublicKey, signature: bytes, message: bytes) -> None:
        try:
            pub.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        except InvalidSignature as exc:
            raise AuthenticationError("RSA-PSS signature verification failed") from exc

    @staticmethod
    def export_encrypted_pkcs8_pem(priv: rsa.RSAPrivateKey, passphrase: bytes) -> bytes:
        if len(passphrase) < 12:
            raise ValidationError("PEM encryption passphrase must be at least 12 bytes")
        return priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
        )
