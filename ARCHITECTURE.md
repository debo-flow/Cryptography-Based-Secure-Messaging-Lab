# Architecture Overview (`v2.0.0`)

`secure_messaging_lab` enforces unidirectional trust boundaries across five layers under `src/secure_messaging_lab/`:

1. **Primitives (`primitives/`):** Stateless, fail-closed wrappers over PyCA `cryptography >= 47.0.0`:
   - `aead.py`: Versioned `AES-256-GCM` and `ChaCha20-Poly1305` envelopes authenticating header + length-prefixed AAD with a `2^31` per-key message cap.
   - `kdf.py`: OWASP `Argon2id` (46 MiB baseline / 19 MiB constrained) with Unicode NFKC normalization, `Scrypt`, FIPS `PBKDF2-HMAC-SHA256` (>= 600,000 iterations), domain-separated `HKDF-SHA256`, and constant-time `HMAC-SHA256`.
   - `asymmetric.py`: `X25519` (rejecting RFC 7748 all-zero shared secrets), dedicated `Ed25519` identities, prime-only `ECDSA` (`P-256`/`P-384`; `SECT*` binary curves forbidden), and `RSA-3072+` (`OAEP-SHA256`, `PSS-SHA256`, encrypted PKCS#8 PEM).
2. **Protocols (`protocols/`):**
   - `ake.py`: Three-message SIGMA AKE binding identities and ephemeral keys into a canonical length-prefixed transcript with MITM/reflection defenses.
   - `ratchet.py`: Signal Double Ratchet Section 3 providing Forward Secrecy, 1-RTT Post-Compromise Security, transactional rollback on authentication failure, and `MAX_SKIP` DoS bounds.
   - `file_encryption.py`: Hoang et al. STREAM chunked AEAD (`7 B base_nonce || uint32 BE index || final_flag`) with atomic disk writes.
   - `hybrid.py`: Ephemeral `X25519 + HKDF-SHA256 + AES-256-GCM` binding both public keys into AAD.
3. **Governance & Storage (`governance/`, `storage/`):** Unified key lifecycle state machine, Ed25519-signed QR bundles + symmetric 60-digit Safety Numbers, live self-audit/benchmark engine, and `EncryptedSQLiteVault` (`WAL`, `FULL`, `0600`, row-bound AEAD AAD).
4. **Educational Quarantine (`educational/`):** Isolates unauthenticated `AES-CBC` teaching demos with explicit `UserWarning` guards.
5. **Interface (`ui/`):** Thin 6-tab Streamlit 1.69+ app and `csml-lab` CLI launcher governed by hardened `.streamlit/config.toml` defaults (`127.0.0.1`, XSRF/CORS on, `showErrorDetails = "none"`).
