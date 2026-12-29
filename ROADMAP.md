# Roadmap

- **v2.0.0 (Current):** Consolidated `src/` package, Signal Double Ratchet §3, SIGMA AKE, STREAM chunked file AEAD, Encrypted SQLite Vault, RFC/NIST KATs, 95%+ branch coverage, Codespaces DevContainer, and SHA-pinned CI + `zizmor`.
- **v2.1.0 (Post-Quantum Hybrid Handshake):** Add `X25519 + ML-KEM-768` hybrid key agreement aligned with OpenSSH 10.0 and Signal's SCKA / ML-KEM Braid direction.
- **v2.2.0 (Encrypted Headers & Multi-Device):** Implement Signal Double Ratchet Section 4 Header Encryption (`RatchetInitAliceHE` / `RatchetInitBobHE`) and multi-device session export.
