# Cryptography-Based Secure Messaging Lab (`v2.0.0`)

A production-hardened, research-grade Python cryptography laboratory implementing **SIGMA Authenticated Key Exchange**, **Signal Double Ratchet (Section 3)**, **STREAM Chunked File AEAD**, **OWASP Argon2id**, **Ed25519-Signed QR Exchange**, and a **Hardened Encrypted SQLite Vault** — verified against RFC/NIST Known-Answer Test vectors, adversarial tests, Hypothesis fuzzing, and SHA-pinned zero-trust CI.

![Version](https://img.shields.io/badge/release-v2.0.0-00E5FF.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB.svg)
![Cryptography](https://img.shields.io/badge/pyca%2Fcryptography-%3E%3D47.0.0-00C853.svg)
![Typing](https://img.shields.io/badge/mypy-strict-blue.svg)
![License](https://img.shields.io/badge/license-MIT-yellow.svg)

---

## Quickstart (GitHub Codespaces & Local)

### Option A: Open in GitHub Codespaces (Zero Setup)
This repository ships with `.devcontainer/devcontainer.json`. Opening a Codespace automatically installs `uv`, generates `uv.lock`, installs all dependencies, and forwards port `8501`.

```bash
# Run all 7 local quality & security gates
./scripts/verify_all.sh

# Launch the 6-tab Streamlit laboratory on 127.0.0.1:8501
uv run csml-lab
```

### Option B: Local Setup with `uv`
```bash
uv lock
uv sync --frozen --extra dev
./scripts/verify_all.sh
uv run csml-lab
```

---

## Architecture & Cryptographic Guarantees

```text
src/secure_messaging_lab/
├── primitives/          # Stateless, fail-closed wrappers over pyca/cryptography >= 47.0.0
│   ├── aead.py          # AES-256-GCM & ChaCha20-Poly1305 (versioned envelopes, 2^31 cap)
│   ├── kdf.py           # OWASP Argon2id (NFKC), Scrypt, FIPS PBKDF2 (>=600k), HKDF, HMAC
│   └── asymmetric.py    # X25519 (RFC 7748 safe), Ed25519, Prime ECDSA (P-256/P-384), RSA-3072+
├── protocols/           # Authenticated protocol compositions
│   ├── ake.py           # 3-message SIGMA AKE (Ed25519 transcript sigs + HMAC confirmation)
│   ├── ratchet.py       # Signal Double Ratchet §3 (FS, 1-RTT PCS, transactional rollback, MAX_SKIP)
│   ├── file_encryption.py # Hoang et al. STREAM chunked AEAD with atomic disk writes
│   └── hybrid.py        # ECIES ephemeral X25519 + HKDF-SHA256 + AES-256-GCM
├── governance/          # Key lifecycle, out-of-band verification & live auditing
│   ├── key_lifecycle.py # State machine (ACTIVE -> ROTATED -> EXPIRED/REVOKED -> DESTROYED)
│   ├── qr_exchange.py   # Ed25519-signed QR bundles (TTL + replay cache), PNG render, Safety Numbers
│   └── audit.py         # Live adversarial self-audit & monotonic microbenchmark suite
├── storage/
│   └── database.py      # EncryptedSQLiteVault (WAL, FULL, 0600, Argon2id KEK, row-bound AAD)
├── educational/
│   └── legacy_modes.py  # Quarantined unauthenticated AES-CBC teaching demo (with UserWarning)
└── ui/
    ├── app.py           # Thin 6-tab Streamlit 1.69+ interactive lab
    └── launcher.py      # `csml-lab` CLI entrypoint
```

## Verification & Supply-Chain Controls

| Control | Tool / Standard | Policy |
| --- | --- | --- |
| **Standardized KATs** | NIST SP 800-38D, RFC 8439, RFC 7748, RFC 8032, RFC 5869, RFC 4231 | Bit-for-bit test vectors in `tests/test_kat.py` |
| **Adversarial & Fuzzing** | `pytest` + `hypothesis` + `streamlit.testing.v1.AppTest` | Branch coverage `>= 95%` enforced in CI |
| **Static Analysis & Types** | `ruff` (`-S`), `mypy --strict`, `bandit -ll -ii` | Zero warnings/findings permitted |
| **Supply Chain & CI** | SHA-pinned Actions (`permissions: {}`), `uv.lock`, `pip-audit --strict`, `zizmor --persona pedantic`, Dependabot | Zero unpinned tags or vulnerable wheels |

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [TESTING.md](TESTING.md), [ROADMAP.md](ROADMAP.md), and [CHANGELOG.md](CHANGELOG.md) for full details.
