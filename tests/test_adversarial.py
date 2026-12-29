"""Adversarial Security, Protocol Invariant, and Property-Based Test Suite."""

from __future__ import annotations

import io
import json
import os
import secrets
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from hypothesis import given
from hypothesis import strategies as st

from secure_messaging_lab.exceptions import (
    AuthenticationError,
    KeyLifecycleError,
    ProtocolError,
    ReplayAttackError,
)
from secure_messaging_lab.governance.key_lifecycle import KeyLifecycleManager, KeyState
from secure_messaging_lab.governance.qr_exchange import QRExchangeManager
from secure_messaging_lab.primitives.aead import AES256GCMEngine, ChaCha20Poly1305Engine
from secure_messaging_lab.primitives.asymmetric import (
    IdentityKeyPair,
    x25519_public_bytes,
    x25519_safe_exchange,
)
from secure_messaging_lab.primitives.kdf import (
    Argon2Profile,
    hash_password_phc,
    verify_password_phc,
)
from secure_messaging_lab.protocols.ake import AuthenticatedKeyExchange
from secure_messaging_lab.protocols.file_encryption import StreamFileCipher
from secure_messaging_lab.protocols.hybrid import HybridX25519AEAD
from secure_messaging_lab.protocols.ratchet import DoubleRatchetSession, RatchetHeader
from secure_messaging_lab.storage.database import EncryptedSQLiteVault


@pytest.mark.parametrize("engine_cls", [AES256GCMEngine, ChaCha20Poly1305Engine])
@given(pt=st.binary(max_size=4096), aad=st.binary(max_size=256))
def test_aead_roundtrip_and_tamper_property(
    engine_cls: type[AES256GCMEngine | ChaCha20Poly1305Engine],
    pt: bytes,
    aad: bytes,
) -> None:
    eng = engine_cls(engine_cls.generate_key())
    tok = eng.encrypt(pt, aad)
    assert eng.decrypt(tok, aad) == pt
    flipped = bytearray(tok)
    flipped[-1] ^= 0x01
    with pytest.raises(AuthenticationError):
        eng.decrypt(bytes(flipped), aad)
    with pytest.raises(AuthenticationError):
        eng.decrypt(tok, aad + b"x")


@pytest.mark.parametrize("size", [0, 17, 1024, 1024 * 3, 1024 * 5 + 17])
def test_stream_file_cipher_roundtrip_sizes(size: int) -> None:
    mk = secrets.token_bytes(32)
    payload = os.urandom(size)
    enc, dec = io.BytesIO(), io.BytesIO()
    StreamFileCipher.encrypt_stream(io.BytesIO(payload), enc, mk, chunk_size=1024, aad=b"f.bin")
    StreamFileCipher.decrypt_stream(io.BytesIO(enc.getvalue()), dec, mk, aad=b"f.bin")
    assert dec.getvalue() == payload


def test_stream_file_cipher_blocks_reorder_truncation_duplication_and_drop() -> None:
    mk = secrets.token_bytes(32)
    payload = os.urandom(1024 * 3)
    enc = io.BytesIO()
    StreamFileCipher.encrypt_stream(io.BytesIO(payload), enc, mk, chunk_size=1024, aad=b"doc.pdf")
    raw = enc.getvalue()
    hdr = raw[: StreamFileCipher.HEADER_LEN]
    c0 = raw[StreamFileCipher.HEADER_LEN : StreamFileCipher.HEADER_LEN + 1040]
    c1 = raw[StreamFileCipher.HEADER_LEN + 1040 : StreamFileCipher.HEADER_LEN + 2080]
    c2 = raw[StreamFileCipher.HEADER_LEN + 2080 :]

    for mutated in (
        hdr + c1 + c0 + c2,
        hdr + c0 + c1,
        hdr + c0 + c0 + c2,
        hdr + c0 + c2,
    ):
        with pytest.raises(AuthenticationError):
            StreamFileCipher.decrypt_stream(io.BytesIO(mutated), io.BytesIO(), mk, aad=b"doc.pdf")


def test_sigma_ake_blocks_mitm_reflection_and_low_order_points() -> None:
    alice = IdentityKeyPair.generate("alice")
    bob = IdentityKeyPair.generate("bob")
    mallory = IdentityKeyPair.generate("mallory")
    a_ek, hello = AuthenticatedKeyExchange.initiate(alice)
    bob_state, resp = AuthenticatedKeyExchange.respond(bob, hello, alice.signing_public_bytes)
    alice_rk, finish = AuthenticatedKeyExchange.finalize_initiator(
        alice, a_ek, hello, resp, bob.signing_public_bytes
    )
    bob_rk = AuthenticatedKeyExchange.finalize_responder(bob_state, finish)
    assert alice_rk == bob_rk

    with pytest.raises(ProtocolError):
        AuthenticatedKeyExchange.respond(alice, hello, alice.signing_public_bytes)

    with pytest.raises(AuthenticationError):
        AuthenticatedKeyExchange.respond(bob, hello, mallory.signing_public_bytes)

    with pytest.raises(AuthenticationError):
        AuthenticatedKeyExchange.finalize_initiator(
            alice, a_ek, hello, resp, mallory.signing_public_bytes
        )

    with pytest.raises(ProtocolError):
        x25519_safe_exchange(X25519PrivateKey.generate(), b"\x00" * 32)


def test_double_ratchet_forward_secrecy_pcs_rollback_and_max_skip() -> None:
    sk = secrets.token_bytes(32)
    bob_kp = X25519PrivateKey.generate()
    alice = DoubleRatchetSession.init_alice(sk, x25519_public_bytes(bob_kp), b"session-ad")
    bob = DoubleRatchetSession.init_bob(sk, bob_kp, b"session-ad")

    h0, c0 = alice.encrypt(b"pre-compromise-secret")
    h1, c1 = alice.encrypt(b"out-of-order-first")
    h2, c2 = alice.encrypt(b"out-of-order-second")
    assert bob.decrypt(h0, c0) == b"pre-compromise-secret"
    assert bob.decrypt(h2, c2) == b"out-of-order-second"
    assert bob.decrypt(h1, c1) == b"out-of-order-first"

    eve_stolen = DoubleRatchetSession.import_state_bytes(bob.export_state_bytes())

    eve_stolen.nr = 0
    with pytest.raises(AuthenticationError):
        eve_stolen.decrypt(h0, c0)

    eve_stolen = DoubleRatchetSession.import_state_bytes(bob.export_state_bytes())
    hb1, cb1 = bob.encrypt(b"bob-turn-1")
    assert alice.decrypt(hb1, cb1) == b"bob-turn-1"
    ha2, ca2 = alice.encrypt(b"alice-turn-2")
    assert bob.decrypt(ha2, ca2) == b"alice-turn-2"
    assert eve_stolen.decrypt(ha2, ca2) == b"alice-turn-2"
    hb2, cb2 = bob.encrypt(b"bob-turn-2-fresh-dh")
    assert alice.decrypt(hb2, cb2) == b"bob-turn-2-fresh-dh"
    ha3, ca3 = alice.encrypt(b"healed-secret-turn-3")
    assert bob.decrypt(ha3, ca3) == b"healed-secret-turn-3"
    with pytest.raises(AuthenticationError):
        eve_stolen.decrypt(ha3, ca3)

    ha4, ca4 = alice.encrypt(b"valid-after-tamper")
    bad_hdr = RatchetHeader(dh_pub=ha4.dh_pub, pn=ha4.pn + 1, n=ha4.n)
    with pytest.raises(AuthenticationError):
        bob.decrypt(bad_hdr, ca4)
    assert bob.decrypt(ha4, ca4) == b"valid-after-tamper"
    with pytest.raises(ReplayAttackError):
        bob.decrypt(ha4, ca4)
    with pytest.raises(ProtocolError):
        bob.decrypt(RatchetHeader(dh_pub=ha4.dh_pub, pn=ha4.pn, n=ha4.n + 5000), ca4)


def test_hybrid_key_lifecycle_qr_and_argon2id() -> None:
    rec = X25519PrivateKey.generate()
    env = HybridX25519AEAD.encrypt(x25519_public_bytes(rec), b"hello", b"ctx")
    assert HybridX25519AEAD.decrypt(rec, env, b"ctx") == b"hello"
    with pytest.raises(AuthenticationError):
        HybridX25519AEAD.decrypt(rec, env, b"wrong-ctx")

    mgr = KeyLifecycleManager()
    k1 = mgr.create_symmetric_key("k1")
    mgr.rotate_key("k1", "k2")
    with pytest.raises(KeyLifecycleError):
        k1.check_encrypt_allowed()
    k1.check_decrypt_allowed()
    mgr.revoke_and_destroy("k1")
    assert k1.state == KeyState.DESTROYED and len(k1.material) == 0

    alice = IdentityKeyPair.generate("alice")
    bob = IdentityKeyPair.generate("bob")
    qr = QRExchangeManager()
    bundle = qr.create_signed_bundle(alice, x25519_public_bytes(rec), ttl_seconds=120)
    parsed = qr.verify_bundle(bundle)
    assert parsed["user_id"] == "alice"
    with pytest.raises(ReplayAttackError):
        qr.verify_bundle(bundle)
    spoof = json.loads(bundle)
    spoof["payload"]["user_id"] = "mallory"
    with pytest.raises(AuthenticationError):
        qr.verify_bundle(json.dumps(spoof))
    assert qr.safety_number(
        "alice", alice.signing_public_bytes, "bob", bob.signing_public_bytes
    ) == qr.safety_number("bob", bob.signing_public_bytes, "alice", alice.signing_public_bytes)

    fast_profile = Argon2Profile(memory_cost_kib=7168, iterations=1, lanes=1)
    phc = hash_password_phc("correct horse battery staple", profile=fast_profile)
    assert verify_password_phc("correct horse battery staple", phc)
    assert not verify_password_phc("wrong passphrase", phc)


def test_encrypted_sqlite_vault_security_invariants(tmp_path: Path) -> None:
    db_file = tmp_path / "vault.db"
    fast_profile = Argon2Profile(memory_cost_kib=7168, iterations=1, lanes=1)
    with EncryptedSQLiteVault(db_file, "master-passphrase-123!", kdf_profile=fast_profile) as vault:
        vault.put_secret("alice", "identity_key", b"ALICE_RAW_PRIVATE_SECRET")
        vault.put_secret("bob", "identity_key", b"BOB_RAW_PRIVATE_SECRET")
        assert vault.get_secret("alice", "identity_key") == b"ALICE_RAW_PRIVATE_SECRET"

        assert b"ALICE_RAW_PRIVATE_SECRET" not in db_file.read_bytes()

        if os.name == "posix":
            assert (db_file.stat().st_mode & 0o777) == 0o600

        bob_ct = vault._conn.execute(
            "SELECT ciphertext FROM encrypted_secrets WHERE record_id = 'bob'"
        ).fetchone()[0]
        vault._conn.execute(
            "UPDATE encrypted_secrets SET ciphertext = ? WHERE record_id = 'alice'", (bob_ct,)
        )
        with pytest.raises(AuthenticationError):
            vault.get_secret("alice", "identity_key")

        with pytest.raises(KeyError):
            vault.get_secret("alice' OR '1'='1", "identity_key")

    with pytest.raises(AuthenticationError):
        EncryptedSQLiteVault(db_file, "wrong-passphrase", kdf_profile=fast_profile)
