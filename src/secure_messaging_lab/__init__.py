"""Cryptography-Based Secure Messaging Lab (v2.0.0)."""

from __future__ import annotations

__version__ = "2.0.0"

from secure_messaging_lab.config import LabSettings
from secure_messaging_lab.exceptions import (
    AuthenticationError,
    CryptoLabError,
    KeyLifecycleError,
    ProtocolError,
    ReplayAttackError,
    ValidationError,
)
from secure_messaging_lab.governance.audit import (
    AuditCheckResult,
    BenchmarkMetric,
    SecurityAuditSuite,
)
from secure_messaging_lab.governance.key_lifecycle import (
    KeyLifecycleManager,
    KeyState,
    ManagedKey,
)
from secure_messaging_lab.governance.qr_exchange import QRExchangeManager
from secure_messaging_lab.primitives.aead import (
    AEADAlgorithm,
    AES256GCMEngine,
    ChaCha20Poly1305Engine,
)
from secure_messaging_lab.primitives.asymmetric import (
    IdentityKeyPair,
    PrimeCurveECDSA,
    RSA3072Engine,
    x25519_public_bytes,
    x25519_safe_exchange,
)
from secure_messaging_lab.primitives.kdf import (
    OWASP_ARGON2ID_BASELINE,
    OWASP_ARGON2ID_CONSTRAINED,
    Argon2Profile,
    derive_key_argon2id,
    derive_key_pbkdf2_fips,
    derive_key_scrypt,
    generate_salt,
    hash_password_phc,
    hkdf_sha256,
    hmac_sha256,
    verify_hmac_sha256,
    verify_password_phc,
)
from secure_messaging_lab.protocols.ake import AuthenticatedKeyExchange
from secure_messaging_lab.protocols.file_encryption import StreamFileCipher
from secure_messaging_lab.protocols.hybrid import HybridX25519AEAD
from secure_messaging_lab.protocols.ratchet import DoubleRatchetSession, RatchetHeader
from secure_messaging_lab.storage.database import EncryptedSQLiteVault

__all__ = [
    "__version__",
    "AEADAlgorithm",
    "AES256GCMEngine",
    "Argon2Profile",
    "AuditCheckResult",
    "AuthenticatedKeyExchange",
    "AuthenticationError",
    "BenchmarkMetric",
    "ChaCha20Poly1305Engine",
    "CryptoLabError",
    "DoubleRatchetSession",
    "EncryptedSQLiteVault",
    "HybridX25519AEAD",
    "IdentityKeyPair",
    "KeyLifecycleError",
    "KeyLifecycleManager",
    "KeyState",
    "LabSettings",
    "ManagedKey",
    "OWASP_ARGON2ID_BASELINE",
    "OWASP_ARGON2ID_CONSTRAINED",
    "PrimeCurveECDSA",
    "ProtocolError",
    "QRExchangeManager",
    "RSA3072Engine",
    "RatchetHeader",
    "ReplayAttackError",
    "SecurityAuditSuite",
    "StreamFileCipher",
    "ValidationError",
    "derive_key_argon2id",
    "derive_key_pbkdf2_fips",
    "derive_key_scrypt",
    "generate_salt",
    "hash_password_phc",
    "hkdf_sha256",
    "hmac_sha256",
    "verify_hmac_sha256",
    "verify_password_phc",
    "x25519_public_bytes",
    "x25519_safe_exchange",
]
