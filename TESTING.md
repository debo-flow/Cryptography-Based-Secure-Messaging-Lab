# Testing & Verification Guide

All cryptographic, protocol, governance, storage, and UI components are verified through four complementary layers:

1. **Known-Answer Tests (`tests/test_kat.py`):** Exact standardized vectors for NIST SP 800-38D (AES-256-GCM TC16), RFC 8439 (ChaCha20-Poly1305 §2.8.2), RFC 7748 (X25519 §6.1), RFC 8032 (Ed25519 TV1), RFC 5869 (HKDF-SHA256 TC1), and RFC 4231 (HMAC-SHA256 TC1–TC2).
2. **Adversarial & Property-Based Suite (`tests/test_adversarial.py`):** Hypothesis AEAD fuzzing, STREAM chunk reorder/drop/duplication/truncation attacks, SIGMA AKE MITM/reflection/low-order-point attacks, Double Ratchet Forward Secrecy and 1-RTT Post-Compromise Security healing, QR forgery/replay, and SQLite Vault cross-row ciphertext substitution & SQLi tests.
3. **Primitives, Governance & Disk I/O (`tests/test_governance_and_primitives.py`):** Config validation, nonce ceilings, prime ECDSA / RSA-3072 encrypted PKCS#8, atomic file encryption rollback, key lifecycle transitions, and live compliance audit/benchmarks.
4. **Headless Streamlit UI (`tests/test_ui.py`):** Full 6-tab interaction suite via `streamlit.testing.v1.AppTest` and CLI launcher coverage.

Run the complete local verification suite:

```bash
./scripts/verify_all.sh
```
