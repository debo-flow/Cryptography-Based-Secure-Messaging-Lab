"""Unit & Branch-Coverage Suite for Config, Audit, Primitives, Disk I/O, and Edge Cases."""

from __future__ import annotations

import io
import json
import secrets
import time
import warnings
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from secure_messaging_lab.config import LabSettings
from secure_messaging_lab.educational.legacy_modes import aes_cbc_educational_demo
from secure_messaging_lab.exceptions import (
    AuthenticationError,
    KeyLifecycleError,
    ProtocolError,
    ValidationError,
)
from secure_messaging_lab.governance.audit import SecurityAuditSuite
from secure_messaging_lab.governance.key_lifecycle import KeyLifecycleManager, KeyState
from secure_messaging_lab.governance.qr_exchange import QRExchangeManager
from secure_messaging_lab.primitives.aead import AES256GCMEngine, ChaCha20Poly1305Engine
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
    hkdf_sha256,
    hmac_sha256,
    normalize_passphrase,
    verify_hmac_sha256,
)
from secure_messaging_lab.protocols.file_encryption import StreamFileCipher
from secure_messaging_lab.protocols.hybrid import HybridX25519AEAD
from secure_messaging_lab.protocols.ratchet import DoubleRatchetSession, RatchetHeader
from secure_messaging_lab.storage.database import EncryptedSQLiteVault


def test_config_profiles_and_validation() -> None:
    default_cfg = LabSettings()
    assert default_cfg.argon2_profile == OWASP_ARGON2ID_CONSTRAINED
    baseline_cfg = LabSettings(argon2_mode="baseline")
    assert baseline_cfg.argon2_profile == OWASP_ARGON2ID_BASELINE


def test_aead_validation_and_nonce_ceiling() -> None:
    with pytest.raises(ValidationError):
        AES256GCMEngine(b"short")
    eng = AES256GCMEngine(AES256GCMEngine.generate_key())
    with pytest.raises(AuthenticationError):
        eng.decrypt(b"short")
    tok = eng.encrypt(b"hello")
    assert eng.messages_encrypted == 1
    chacha = ChaCha20Poly1305Engine(ChaCha20Poly1305Engine.generate_key())
    with pytest.raises(AuthenticationError):
        chacha.decrypt(tok)
    eng._msg_count = AES256GCMEngine.MAX_MESSAGES_PER_KEY
    with pytest.raises(KeyLifecycleError):
        eng.encrypt(b"too-many")


def test_kdf_nfkc_scrypt_pbkdf2_and_hmac() -> None:
    assert normalize_passphrase("caf\u00e9") == normalize_passphrase("cafe\u0301")
    with pytest.raises(ValidationError):
        normalize_passphrase("")
    with pytest.raises(ValidationError):
        generate_salt(8)
    salt = generate_salt(16)
    fast = Argon2Profile(memory_cost_kib=7168, iterations=1, lanes=1)
    assert len(derive_key_argon2id("secret", salt, profile=fast)) == 32
    with pytest.raises(ValidationError):
        derive_key_argon2id("secret", b"short", profile=fast)
    assert len(derive_key_scrypt("secret", salt)) == 32
    with pytest.raises(ValidationError):
        derive_key_scrypt("secret", b"short")
    assert len(derive_key_pbkdf2_fips("secret", salt)) == 32
    with pytest.raises(ValidationError):
        derive_key_pbkdf2_fips("secret", b"short")
    with pytest.raises(ValidationError):
        derive_key_pbkdf2_fips("secret", salt, iterations=100_000)
    with pytest.raises(ValidationError):
        hkdf_sha256(b"ikm", 32, info=b"")
    with pytest.raises(ValidationError):
        hkdf_sha256(b"ikm", 0, info=b"ctx")
    with pytest.raises(ValidationError):
        hmac_sha256(b"short-key", b"msg")
    key = secrets.token_bytes(32)
    tag = hmac_sha256(key, b"msg")
    verify_hmac_sha256(key, b"msg", tag)
    with pytest.raises(AuthenticationError):
        verify_hmac_sha256(key, b"tampered", tag)


def test_prime_ecdsa_and_rsa3072_roundtrip_and_encrypted_pem() -> None:
    with pytest.raises(ValidationError):
        IdentityKeyPair.generate("   ")
    with pytest.raises(AuthenticationError):
        IdentityKeyPair.verify(b"short", b"sig", b"msg")

    for curve in ("P-256", "P-384"):
        priv = PrimeCurveECDSA.generate(curve)
        sig = PrimeCurveECDSA.sign(priv, b"payload")
        PrimeCurveECDSA.verify(priv.public_key(), sig, b"payload")
        with pytest.raises(AuthenticationError):
            PrimeCurveECDSA.verify(priv.public_key(), sig, b"tampered")
    with pytest.raises(ValidationError):
        PrimeCurveECDSA.generate("SECT233K1")

    with pytest.raises(ValidationError):
        RSA3072Engine.generate(2048)
    rsa_priv = RSA3072Engine.generate(3072)
    ct = RSA3072Engine.encrypt_oaep(rsa_priv.public_key(), b"session-key")
    assert RSA3072Engine.decrypt_oaep(rsa_priv, ct) == b"session-key"
    with pytest.raises(AuthenticationError):
        RSA3072Engine.decrypt_oaep(rsa_priv, b"\x00" * len(ct))
    sig_pss = RSA3072Engine.sign_pss(rsa_priv, b"doc")
    RSA3072Engine.verify_pss(rsa_priv.public_key(), sig_pss, b"doc")
    with pytest.raises(AuthenticationError):
        RSA3072Engine.verify_pss(rsa_priv.public_key(), sig_pss, b"other")
    pem = RSA3072Engine.export_encrypted_pkcs8_pem(rsa_priv, b"strong-passphrase-123")
    assert b"ENCRYPTED PRIVATE KEY" in pem
    loaded = serialization.load_pem_private_key(pem, password=b"strong-passphrase-123")
    assert isinstance(loaded, rsa.RSAPrivateKey) and loaded.key_size == 3072
    with pytest.raises(ValidationError):
        RSA3072Engine.export_encrypted_pkcs8_pem(rsa_priv, b"short")
    with pytest.raises(ValidationError):
        x25519_safe_exchange(X25519PrivateKey.generate(), b"short")

    with pytest.raises(ValidationError):
        HybridX25519AEAD.encrypt(b"short", b"pt")
    with pytest.raises(AuthenticationError):
        HybridX25519AEAD.decrypt(X25519PrivateKey.generate(), b"short")
    with pytest.raises(AuthenticationError):
        HybridX25519AEAD.decrypt(X25519PrivateKey.generate(), b"\x99" + b"\x00" * 64)


def test_stream_file_atomic_disk_roundtrip_and_rollback(tmp_path: Path) -> None:
    src = tmp_path / "plain.bin"
    enc = tmp_path / "plain.bin.csml"
    dec = tmp_path / "recovered.bin"
    payload = secrets.token_bytes(1024 * 7 + 19)
    src.write_bytes(payload)
    key = secrets.token_bytes(32)

    StreamFileCipher.encrypt_file_atomic(src, enc, key, aad=b"plain.bin")
    StreamFileCipher.decrypt_file_atomic(enc, dec, key, aad=b"plain.bin")
    assert dec.read_bytes() == payload

    with pytest.raises(ValidationError):
        StreamFileCipher.encrypt_stream(io.BytesIO(b"a"), io.BytesIO(), b"short")
    with pytest.raises(ValidationError):
        StreamFileCipher.encrypt_stream(io.BytesIO(b"a"), io.BytesIO(), key, chunk_size=10)
    with pytest.raises(AuthenticationError):
        StreamFileCipher.decrypt_stream(io.BytesIO(b"short"), io.BytesIO(), key)
    with pytest.raises(AuthenticationError):
        StreamFileCipher.decrypt_stream(io.BytesIO(b"BAD!" + b"\x00" * 60), io.BytesIO(), key)

    bad_out = tmp_path / "should_not_exist.bin"
    corrupted = bytearray(enc.read_bytes())
    corrupted[-1] ^= 0xFF
    enc.write_bytes(bytes(corrupted))
    with pytest.raises(AuthenticationError):
        StreamFileCipher.decrypt_file_atomic(enc, bad_out, key, aad=b"plain.bin")
    assert not bad_out.exists()


def test_qr_png_rendering_ratchet_serialization_and_vault_delete() -> None:
    alice = IdentityKeyPair.generate("alice")
    x_pub = x25519_public_bytes(X25519PrivateKey.generate())
    qr_mgr = QRExchangeManager()
    bundle = qr_mgr.create_signed_bundle(alice, x_pub, ttl_seconds=120)
    png = qr_mgr.render_qr_png(bundle)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    with pytest.raises(ValidationError):
        qr_mgr.render_qr_png("   ")
    with pytest.raises(ValidationError):
        qr_mgr.create_signed_bundle(alice, b"short")
    with pytest.raises(ValidationError):
        qr_mgr.create_signed_bundle(alice, x_pub, ttl_seconds=5)
    with pytest.raises(AuthenticationError):
        qr_mgr.verify_bundle("not-json")
    with pytest.raises(ProtocolError):
        qr_mgr.verify_bundle(bundle, now=int(time.time()) + 10_000)

    hdr = RatchetHeader(dh_pub=x_pub, pn=2, n=5)
    assert RatchetHeader.from_bytes(hdr.to_bytes()) == hdr
    with pytest.raises(ValidationError):
        RatchetHeader(dh_pub=b"short", pn=0, n=0).to_bytes()
    with pytest.raises(ValidationError):
        RatchetHeader.from_bytes(b"short")

    bob_kp = X25519PrivateKey.generate()
    with pytest.raises(ValidationError):
        DoubleRatchetSession.init_bob(b"short", bob_kp)
    bob = DoubleRatchetSession.init_bob(secrets.token_bytes(32), bob_kp, b"ad")
    with pytest.raises(ProtocolError):
        bob.encrypt(b"cannot-send-first")
    reloaded = DoubleRatchetSession.import_state_bytes(bob.export_state_bytes())
    assert reloaded.rk == bob.rk
    with pytest.raises(ValidationError):
        DoubleRatchetSession.import_state_bytes(json.dumps({"v": 99}).encode())

    fast = Argon2Profile(memory_cost_kib=7168, iterations=1, lanes=1)
    with EncryptedSQLiteVault(":memory:", "pass123!", kdf_profile=fast) as vault:
        vault.put_secret("k1", "key", b"value")
        assert vault.delete_secret("k1") is True
        assert vault.delete_secret("k1") is False
        with pytest.raises(ValidationError):
            vault.put_secret("bad|id", "key", b"value")

    mgr = KeyLifecycleManager()
    k = mgr.create_symmetric_key("exp-key", ttl_seconds=0.01)
    with pytest.raises(ValidationError):
        mgr.create_symmetric_key("exp-key")
    with pytest.raises(ValidationError):
        mgr.create_symmetric_key("bad-ttl", ttl_seconds=-1.0)
    with pytest.raises(KeyLifecycleError):
        k.check_encrypt_allowed(now=time.time() + 10.0)
    assert k.state == KeyState.EXPIRED
    mgr.revoke_and_destroy("exp-key")
    with pytest.raises(KeyLifecycleError):
        k.rotate_out()
    with pytest.raises(KeyLifecycleError):
        k.check_encrypt_allowed()
    with pytest.raises(KeyLifecycleError):
        mgr.get("does-not-exist")


def test_unified_audit_suite_benchmarks_and_educational_warning() -> None:
    checks = SecurityAuditSuite.run_compliance_audit()
    assert len(checks) == 7
    assert all(c.passed for c in checks)

    metrics = SecurityAuditSuite.run_standard_benchmarks(iterations=5, payload_bytes=4096)
    assert len(metrics) == 5
    assert all(m.ops_per_sec > 0 for m in metrics)
    with pytest.raises(ValidationError):
        SecurityAuditSuite.benchmark_operation("bad", lambda: None, iterations=0)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        iv, ct = aes_cbc_educational_demo(AES256GCMEngine.generate_key(), b"hello")
        assert len(iv) == 16 and len(ct) == 16
        assert any("EDUCATIONAL ONLY" in str(w.message) for w in caught)
    with pytest.raises(ValidationError):
        aes_cbc_educational_demo(b"short", b"hello")
