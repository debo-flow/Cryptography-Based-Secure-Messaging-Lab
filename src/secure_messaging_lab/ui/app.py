"""Full 6-Tab Production-Hardened Streamlit 1.69+ Cryptography Laboratory."""

from __future__ import annotations

import io
import json
import secrets
import warnings

import streamlit as st
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from secure_messaging_lab.educational.legacy_modes import aes_cbc_educational_demo
from secure_messaging_lab.exceptions import AuthenticationError, CryptoLabError
from secure_messaging_lab.governance.audit import SecurityAuditSuite
from secure_messaging_lab.governance.key_lifecycle import KeyLifecycleManager
from secure_messaging_lab.governance.qr_exchange import QRExchangeManager
from secure_messaging_lab.primitives.aead import AES256GCMEngine, ChaCha20Poly1305Engine
from secure_messaging_lab.primitives.asymmetric import (
    IdentityKeyPair,
    PrimeCurveECDSA,
    RSA3072Engine,
    x25519_public_bytes,
)
from secure_messaging_lab.primitives.kdf import (
    OWASP_ARGON2ID_CONSTRAINED,
    hash_password_phc,
    verify_password_phc,
)
from secure_messaging_lab.protocols.ake import AuthenticatedKeyExchange
from secure_messaging_lab.protocols.file_encryption import StreamFileCipher
from secure_messaging_lab.protocols.hybrid import HybridX25519AEAD
from secure_messaging_lab.protocols.ratchet import DoubleRatchetSession
from secure_messaging_lab.storage.database import EncryptedSQLiteVault


def _render_ratchet_tab() -> None:
    st.subheader("End-to-End SIGMA AKE + Signal Double Ratchet")
    if "dr_ready" not in st.session_state and st.button(
        "Initialize SIGMA AKE & Ratchet Session", key="init_dr"
    ):
        alice_id = IdentityKeyPair.generate("alice@lab")
        bob_id = IdentityKeyPair.generate("bob@lab")
        a_ek, hello = AuthenticatedKeyExchange.initiate(alice_id)
        bob_state, resp = AuthenticatedKeyExchange.respond(
            bob_id, hello, alice_id.signing_public_bytes
        )
        alice_rk, finish = AuthenticatedKeyExchange.finalize_initiator(
            alice_id, a_ek, hello, resp, bob_id.signing_public_bytes
        )
        bob_rk = AuthenticatedKeyExchange.finalize_responder(bob_state, finish)
        bob_ratchet_kp = X25519PrivateKey.generate()
        ad = alice_id.signing_public_bytes + bob_id.signing_public_bytes
        st.session_state["alice_dr"] = DoubleRatchetSession.init_alice(
            alice_rk, x25519_public_bytes(bob_ratchet_kp), ad
        )
        st.session_state["bob_dr"] = DoubleRatchetSession.init_bob(bob_rk, bob_ratchet_kp, ad)
        st.session_state["safety_number"] = QRExchangeManager.safety_number(
            alice_id.user_id,
            alice_id.signing_public_bytes,
            bob_id.user_id,
            bob_id.signing_public_bytes,
        )
        st.session_state["dr_log"] = []
        st.session_state["dr_ready"] = True

    if st.session_state.get("dr_ready"):
        st.code(f"Verified 60-Digit Safety Number:\n{st.session_state['safety_number']}")
        col1, col2 = st.columns(2)
        with col1:
            alice_msg = st.text_input("Alice -> Bob", value="Forward-secret message", key="a_msg")
            if st.button("Send as Alice", key="send_a"):
                hdr, ct = st.session_state["alice_dr"].encrypt(alice_msg.encode("utf-8"))
                pt = st.session_state["bob_dr"].decrypt(hdr, ct)
                st.session_state["dr_log"].append(
                    f"Alice -> Bob (n={hdr.n}, pn={hdr.pn}): {pt.decode('utf-8')}"
                )
        with col2:
            bob_msg = st.text_input("Bob -> Alice", value="DH-ratchet reply", key="b_msg")
            if st.button("Send as Bob", key="send_b"):
                try:
                    hdr, ct = st.session_state["bob_dr"].encrypt(bob_msg.encode("utf-8"))
                    pt = st.session_state["alice_dr"].decrypt(hdr, ct)
                    st.session_state["dr_log"].append(
                        f"Bob -> Alice (n={hdr.n}, pn={hdr.pn}): {pt.decode('utf-8')}"
                    )
                except CryptoLabError as exc:
                    st.warning(str(exc))

        for entry in st.session_state.get("dr_log", []):
            st.success(entry)


def _render_aead_and_hybrid_tab() -> None:
    st.subheader("AEAD Envelopes & ECIES Hybrid X25519 Encryption")
    alg = st.selectbox(
        "Cipher",
        ["AES-256-GCM", "ChaCha20-Poly1305", "Hybrid X25519 + AES-256-GCM"],
        key="aead_alg",
    )
    text = st.text_area("Plaintext", "Authenticated payload", key="aead_pt")
    aad = st.text_input("Associated Data (AAD)", "channel:general", key="aead_aad")
    simulate_tamper = st.checkbox(
        "Simulate 1-bit ciphertext tamper attack", value=False, key="aead_tamper"
    )
    if st.button("Run Encrypt / Verify", key="run_aead"):
        pt_bytes, aad_bytes = text.encode("utf-8"), aad.encode("utf-8")
        try:
            if alg == "Hybrid X25519 + AES-256-GCM":
                rec = X25519PrivateKey.generate()
                token = HybridX25519AEAD.encrypt(x25519_public_bytes(rec), pt_bytes, aad_bytes)
                wire = bytearray(token)
                if simulate_tamper:
                    wire[-1] ^= 0x01
                recovered = HybridX25519AEAD.decrypt(rec, bytes(wire), aad_bytes)
            else:
                engine: AES256GCMEngine | ChaCha20Poly1305Engine = (
                    AES256GCMEngine(AES256GCMEngine.generate_key())
                    if alg == "AES-256-GCM"
                    else ChaCha20Poly1305Engine(ChaCha20Poly1305Engine.generate_key())
                )
                token = engine.encrypt(pt_bytes, aad_bytes)
                wire = bytearray(token)
                if simulate_tamper:
                    wire[-1] ^= 0x01
                recovered = engine.decrypt(bytes(wire), aad_bytes)
            st.success(
                f"Authenticated plaintext ({len(token)} B wire): {recovered.decode('utf-8')}"
            )
        except AuthenticationError as exc:
            st.error(f"Fail-closed rejection as expected: {exc}")


def _render_asymmetric_and_kdf_tab() -> None:
    st.subheader("Digital Signatures (Ed25519 / P-256 / RSA-3072) & OWASP Argon2id")
    msg = st.text_input("Message to Sign", "Verify this payload", key="sig_msg")
    scheme = st.selectbox(
        "Signature Scheme", ["Ed25519", "ECDSA P-256", "RSA-3072 PSS"], key="sig_scheme"
    )
    if st.button("Generate Key, Sign & Verify", key="run_sig"):
        data = msg.encode("utf-8")
        if scheme == "Ed25519":
            kp = IdentityKeyPair.generate("signer@lab")
            sig = kp.sign(data)
            IdentityKeyPair.verify(kp.signing_public_bytes, sig, data)
        elif scheme == "ECDSA P-256":
            ec_priv = PrimeCurveECDSA.generate("P-256")
            sig = PrimeCurveECDSA.sign(ec_priv, data)
            PrimeCurveECDSA.verify(ec_priv.public_key(), sig, data)
        else:
            rsa_priv = RSA3072Engine.generate(3072)
            sig = RSA3072Engine.sign_pss(rsa_priv, data)
            RSA3072Engine.verify_pss(rsa_priv.public_key(), sig, data)
        st.success(f"{scheme} verified ({len(sig)} B signature): {sig.hex()[:64]}...")

    st.divider()
    pw = st.text_input(
        "Passphrase for OWASP Argon2id (19 MiB, t=2, p=1)",
        type="password",
        key="pw_kdf",
    )
    if st.button("Hash & Verify PHC String", key="run_kdf") and pw:
        phc = hash_password_phc(pw, profile=OWASP_ARGON2ID_CONSTRAINED)
        verified = verify_password_phc(pw, phc)
        st.code(phc)
        if verified:
            st.success("Constant-time Argon2id PHC verification succeeded.")


def _run_stream_roundtrip(raw: bytes, label: str) -> None:
    key = AES256GCMEngine.generate_key()
    enc_buf, dec_buf = io.BytesIO(), io.BytesIO()
    StreamFileCipher.encrypt_stream(io.BytesIO(raw), enc_buf, key, aad=label.encode("utf-8"))
    StreamFileCipher.decrypt_stream(
        io.BytesIO(enc_buf.getvalue()), dec_buf, key, aad=label.encode("utf-8")
    )
    if dec_buf.getvalue() != raw:
        raise AuthenticationError("STREAM round-trip plaintext mismatch")
    st.success(
        f"Encrypted '{label}' ({len(raw):,} B -> {len(enc_buf.getvalue()):,} B) and verified bit-for-bit."
    )


def _render_stream_file_tab() -> None:
    st.subheader("STREAM Chunked AEAD File Encryption (Hoang et al.)")
    if st.button("Run Built-In 64 KiB STREAM Self-Test", key="run_stream_demo"):
        _run_stream_roundtrip(secrets.token_bytes(65_536 + 17), "sample-64k.bin")
    uploaded = st.file_uploader("Upload file for STREAM chunked encryption")
    if uploaded is not None:
        _run_stream_roundtrip(uploaded.getvalue(), uploaded.name)


def _render_qr_and_vault_tab() -> None:
    st.subheader("Signed QR Public-Key Exchange & Hardened Encrypted SQLite Vault")
    if st.button("Generate Signed QR Bundle & Verify", key="run_qr"):
        alice = IdentityKeyPair.generate("alice@lab")
        x_pub = x25519_public_bytes(X25519PrivateKey.generate())
        mgr = QRExchangeManager()
        bundle = mgr.create_signed_bundle(alice, x_pub, ttl_seconds=300)
        png = mgr.render_qr_png(bundle)
        parsed = mgr.verify_bundle(bundle)
        st.image(png, caption=f"Ed25519-Signed QR Bundle ({parsed['user_id']})", width=260)
        st.json(json.loads(bundle))

    st.divider()
    if st.button("Run Key Lifecycle + In-Memory Encrypted SQLite Vault Check", key="run_vault"):
        km = KeyLifecycleManager()
        k1 = km.create_symmetric_key("session-v1")
        km.rotate_key("session-v1", "session-v2")
        ephemeral_passphrase = secrets.token_urlsafe(24)
        with EncryptedSQLiteVault(":memory:", ephemeral_passphrase) as vault:
            vault.put_secret("alice", "ratchet_state", b"serialized-ratchet-bytes")
            recovered = vault.get_secret("alice", "ratchet_state")
        km.revoke_and_destroy("session-v1")
        st.success(
            f"Vault decrypted {len(recovered)} B with row-bound AAD; revoked key state={k1.state.value}."
        )


def _render_audit_and_benchmarks_tab() -> None:
    st.subheader("Live Cryptographic Compliance Audit, Benchmarks & Educational Quarantine")
    if st.button("Run Live Self-Audit", key="run_audit"):
        checks = SecurityAuditSuite.run_compliance_audit()
        passed = sum(1 for c in checks if c.passed)
        st.metric("Compliance Controls Passed", f"{passed} / {len(checks)}")
        st.dataframe(
            [
                {
                    "ID": c.control_id,
                    "Standard": c.standard,
                    "Control": c.title,
                    "Status": "PASS" if c.passed else "FAIL",
                    "Detail": c.detail,
                }
                for c in checks
            ]
        )

    if st.button("Run Primitive Benchmarks (20 iters)", key="run_bench"):
        metrics = SecurityAuditSuite.run_standard_benchmarks(iterations=20)
        st.dataframe(
            [
                {
                    "Operation": m.operation,
                    "Mean (us)": m.mean_us,
                    "Ops/sec": m.ops_per_sec,
                    "Throughput (MiB/s)": m.throughput_mb_s or "-",
                }
                for m in metrics
            ]
        )

    with st.expander("Quarantined Educational Demo: Why Unauthenticated AES-CBC Fails"):
        if st.button("Trigger Educational CBC Warning Demo", key="run_cbc_demo"):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                iv, ct = aes_cbc_educational_demo(AES256GCMEngine.generate_key(), b"demo")
                st.warning(str(caught[0].message) if caught else "Educational warning emitted")
                st.caption(f"IV ({len(iv)} B) + unauthenticated CBC ciphertext ({len(ct)} B)")


def main() -> None:
    st.set_page_config(page_title="Secure Messaging Lab v2.0", layout="wide")
    st.title("Cryptography-Based Secure Messaging Lab v2.0")
    st.caption(
        "Hardened Signal-grade cryptography lab verified with RFC/NIST KATs, "
        "adversarial tests, and SHA-pinned CI."
    )
    tabs = st.tabs(
        [
            "SIGMA AKE & Double Ratchet",
            "AEAD & Hybrid ECIES",
            "Signatures & KDFs",
            "STREAM File Encryption",
            "QR Exchange & Vault",
            "Security Audit & Benchmarks",
        ]
    )
    with tabs[0]:
        _render_ratchet_tab()
    with tabs[1]:
        _render_aead_and_hybrid_tab()
    with tabs[2]:
        _render_asymmetric_and_kdf_tab()
    with tabs[3]:
        _render_stream_file_tab()
    with tabs[4]:
        _render_qr_and_vault_tab()
    with tabs[5]:
        _render_audit_and_benchmarks_tab()


if __name__ == "__main__":
    main()
