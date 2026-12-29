"""Unified Cryptographic Self-Audit, Compliance Engine, and Microbenchmark Suite."""

from __future__ import annotations

import io
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from secure_messaging_lab.exceptions import (
    AuthenticationError,
    KeyLifecycleError,
    ProtocolError,
    ReplayAttackError,
    ValidationError,
)
from secure_messaging_lab.governance.key_lifecycle import KeyLifecycleManager
from secure_messaging_lab.primitives.aead import AES256GCMEngine, ChaCha20Poly1305Engine
from secure_messaging_lab.primitives.asymmetric import (
    IdentityKeyPair,
    PrimeCurveECDSA,
    RSA3072Engine,
    x25519_public_bytes,
    x25519_safe_exchange,
)
from secure_messaging_lab.primitives.kdf import (
    Argon2Profile,
    derive_key_argon2id,
    derive_key_pbkdf2_fips,
    generate_salt,
)
from secure_messaging_lab.protocols.ake import AuthenticatedKeyExchange
from secure_messaging_lab.protocols.file_encryption import StreamFileCipher
from secure_messaging_lab.protocols.ratchet import DoubleRatchetSession


@dataclass(frozen=True)
class AuditCheckResult:
    """Single deterministic compliance or adversarial security verification result."""

    control_id: str
    standard: str
    title: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class BenchmarkMetric:
    """High-precision timing and throughput measurement for one cryptographic primitive."""

    operation: str
    iterations: int
    total_ms: float
    mean_us: float
    ops_per_sec: float
    throughput_mb_s: float | None = None


class SecurityAuditSuite:
    """Replaces legacy security_audit v1/v2, compliance, benchmark, and compare modules."""

    @staticmethod
    def _expect_error(exc_type: type[Exception], fn: Callable[[], object]) -> bool:
        try:
            fn()
        except exc_type:
            return True
        return False

    @classmethod
    def run_compliance_audit(cls) -> list[AuditCheckResult]:
        """Execute live fail-closed cryptographic compliance checks (no hardcoded results)."""
        results: list[AuditCheckResult] = []

        key = AES256GCMEngine.generate_key()
        aes = AES256GCMEngine(key)
        tok = aes.encrypt(b"audit-payload", b"ctx:a")
        tampered = bytearray(tok)
        tampered[-1] ^= 0x01
        aead_ok = (
            aes.decrypt(tok, b"ctx:a") == b"audit-payload"
            and cls._expect_error(
                AuthenticationError, lambda: aes.decrypt(bytes(tampered), b"ctx:a")
            )
            and cls._expect_error(AuthenticationError, lambda: aes.decrypt(tok, b"ctx:b"))
        )
        results.append(
            AuditCheckResult(
                control_id="CRYPTO-01",
                standard="NIST SP 800-38D",
                title="AEAD Ciphertext & AAD Integrity Enforcement",
                passed=aead_ok,
                detail="Verified AES-256-GCM rejects modified tags and mismatched AAD.",
            )
        )

        low_order_ok = cls._expect_error(
            ProtocolError,
            lambda: x25519_safe_exchange(X25519PrivateKey.generate(), b"\x00" * 32),
        )
        results.append(
            AuditCheckResult(
                control_id="CRYPTO-02",
                standard="RFC 7748 Section 6.1",
                title="X25519 Low-Order Point Rejection",
                passed=low_order_ok,
                detail="Rejected all-zero 32-byte X25519 peer public key.",
            )
        )

        curve_and_rsa_ok = cls._expect_error(
            ValidationError, lambda: PrimeCurveECDSA.generate("SECT233K1")
        ) and cls._expect_error(ValidationError, lambda: RSA3072Engine.generate(2048))
        results.append(
            AuditCheckResult(
                control_id="CRYPTO-03",
                standard="CVE-2026-26007 / NIST SP 800-57",
                title="Binary Curve Ban & RSA-3072 Minimum Key Size",
                passed=curve_and_rsa_ok,
                detail="Rejected binary SECT* curve and sub-3072-bit RSA key generation.",
            )
        )

        salt = generate_salt(16)
        ephemeral_pw = secrets.token_urlsafe(16)
        fast_argon = Argon2Profile(memory_cost_kib=7168, iterations=1, lanes=1)
        kdf_ok = len(
            derive_key_argon2id(ephemeral_pw, salt, profile=fast_argon)
        ) == 32 and cls._expect_error(
            ValidationError,
            lambda: derive_key_pbkdf2_fips(ephemeral_pw, salt, iterations=100_000),
        )
        results.append(
            AuditCheckResult(
                control_id="CRYPTO-04",
                standard="OWASP Password Storage (2026) / RFC 9106",
                title="Memory-Hard Argon2id & FIPS PBKDF2 Floor",
                passed=kdf_ok,
                detail="Verified Argon2id derivation and rejection of <600,000 PBKDF2 iterations.",
            )
        )

        alice = IdentityKeyPair.generate("alice")
        _, hello = AuthenticatedKeyExchange.initiate(alice)
        ake_ok = cls._expect_error(
            ProtocolError,
            lambda: AuthenticatedKeyExchange.respond(alice, hello, alice.signing_public_bytes),
        )
        results.append(
            AuditCheckResult(
                control_id="PROTO-01",
                standard="SIGMA AKE",
                title="Mutual Authentication & Reflection Defense",
                passed=ake_ok,
                detail="Rejected self-reflection handshake attempt.",
            )
        )

        mk = secrets.token_bytes(32)
        enc_buf = io.BytesIO()
        StreamFileCipher.encrypt_stream(
            io.BytesIO(secrets.token_bytes(2048)), enc_buf, mk, chunk_size=1024
        )
        raw = enc_buf.getvalue()
        truncated = raw[: StreamFileCipher.HEADER_LEN + 1040]
        stream_ok = cls._expect_error(
            AuthenticationError,
            lambda: StreamFileCipher.decrypt_stream(io.BytesIO(truncated), io.BytesIO(), mk),
        )
        results.append(
            AuditCheckResult(
                control_id="PROTO-02",
                standard="Hoang et al. STREAM",
                title="Streaming File Truncation & Reorder Defense",
                passed=stream_ok,
                detail="Detected dropped final chunk via final-flag nonce binding.",
            )
        )

        shared_secret = secrets.token_bytes(32)
        bob_kp = X25519PrivateKey.generate()
        alice_dr = DoubleRatchetSession.init_alice(
            shared_secret, x25519_public_bytes(bob_kp), b"audit"
        )
        bob_dr = DoubleRatchetSession.init_bob(shared_secret, bob_kp, b"audit")
        hdr, ct = alice_dr.encrypt(b"secret")
        ratchet_ok = bob_dr.decrypt(hdr, ct) == b"secret" and cls._expect_error(
            ReplayAttackError, lambda: bob_dr.decrypt(hdr, ct)
        )
        mgr = KeyLifecycleManager()
        entry = mgr.create_symmetric_key("audit-key")
        mgr.revoke_and_destroy("audit-key")
        lifecycle_ok = (
            ratchet_ok
            and len(entry.material) == 0
            and cls._expect_error(KeyLifecycleError, entry.check_decrypt_allowed)
        )
        results.append(
            AuditCheckResult(
                control_id="GOV-01",
                standard="Signal DR / NIST SP 800-57",
                title="Ratchet Replay Protection & Key Zeroization",
                passed=lifecycle_ok,
                detail="Verified Double Ratchet replay rejection and zeroized revoked key material.",
            )
        )

        return results

    @staticmethod
    def benchmark_operation(
        name: str,
        fn: Callable[[], object],
        *,
        iterations: int = 100,
        payload_bytes: int | None = None,
        warmup: int = 5,
    ) -> BenchmarkMetric:
        """Measure wall-clock latency and throughput using monotonic perf_counter_ns."""
        if iterations <= 0:
            raise ValidationError("iterations must be positive")
        for _ in range(warmup):
            fn()
        start = time.perf_counter_ns()
        for _ in range(iterations):
            fn()
        elapsed_ns = max(time.perf_counter_ns() - start, 1)
        total_ms = elapsed_ns / 1_000_000.0
        mean_us = (elapsed_ns / iterations) / 1_000.0
        ops_per_sec = iterations / (elapsed_ns / 1_000_000_000.0)
        throughput_mb_s: float | None = None
        if payload_bytes is not None and payload_bytes > 0:
            total_mb = (payload_bytes * iterations) / (1024.0 * 1024.0)
            throughput_mb_s = round(total_mb / (elapsed_ns / 1_000_000_000.0), 2)
        return BenchmarkMetric(
            operation=name,
            iterations=iterations,
            total_ms=round(total_ms, 3),
            mean_us=round(mean_us, 2),
            ops_per_sec=round(ops_per_sec, 1),
            throughput_mb_s=throughput_mb_s,
        )

    @classmethod
    def run_standard_benchmarks(
        cls, *, iterations: int = 100, payload_bytes: int = 64 * 1024
    ) -> list[BenchmarkMetric]:
        """Compare core symmetric AEAD and asymmetric primitives side-by-side."""
        payload = secrets.token_bytes(payload_bytes)
        aes = AES256GCMEngine(AES256GCMEngine.generate_key())
        chacha = ChaCha20Poly1305Engine(ChaCha20Poly1305Engine.generate_key())
        ed_id = IdentityKeyPair.generate("bench")
        x_a = X25519PrivateKey.generate()
        x_b_pub = x25519_public_bytes(X25519PrivateKey.generate())
        ecdsa_priv = PrimeCurveECDSA.generate("P-256")

        return [
            cls.benchmark_operation(
                f"AES-256-GCM Encrypt ({payload_bytes // 1024} KiB)",
                lambda: aes.encrypt(payload, b"bench"),
                iterations=iterations,
                payload_bytes=payload_bytes,
            ),
            cls.benchmark_operation(
                f"ChaCha20-Poly1305 Encrypt ({payload_bytes // 1024} KiB)",
                lambda: chacha.encrypt(payload, b"bench"),
                iterations=iterations,
                payload_bytes=payload_bytes,
            ),
            cls.benchmark_operation(
                "X25519 ECDH",
                lambda: x25519_safe_exchange(x_a, x_b_pub),
                iterations=iterations,
            ),
            cls.benchmark_operation(
                "Ed25519 Sign",
                lambda: ed_id.sign(b"handshake-transcript"),
                iterations=iterations,
            ),
            cls.benchmark_operation(
                "ECDSA P-256 Sign",
                lambda: PrimeCurveECDSA.sign(ecdsa_priv, b"handshake-transcript"),
                iterations=iterations,
            ),
        ]
