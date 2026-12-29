# Security Policy

## Supported Versions

| Version | Supported | Security Standard Baseline |
| --- | --- | --- |
| `2.x` | Yes | PyCA `cryptography >= 47.0.0`, OWASP Argon2id, Signal DR §3, STREAM AEAD |
| `1.x` | No | Legacy `core/` layout; upgrade to `2.0.0` |

## Threat Model

### In-Scope Adversaries
- **Active Network Attacker (Dolev-Yao):** Eavesdropping, packet injection, replay, reordering, truncation, and MITM during key exchange. Mitigated by SIGMA AKE (`X25519 + Ed25519 + HMAC`), Signal Double Ratchet (`AD || header` binding, `MAX_SKIP = 1000`, FIFO cap `2000`), and STREAM chunked file AEAD.
- **Offline Storage Extraction & Tampering:** Read/write access to SQLite vault files at rest. Mitigated by OWASP Argon2id KEK derivation, AES-256-GCM encryption with row-bound AAD (`table|record_id|purpose`), `WAL`/`FULL`/`secure_delete=ON`, and POSIX `0600` permissions.
- **Supply-Chain & CI Compromise:** Mutable GitHub Action tags or vulnerable PyPI packages. Mitigated by 40-character SHA pinning, `permissions: {}`, `uv.lock`, `zizmor`, Bandit, and `pip-audit`.

### Out-of-Scope Adversaries
- Compromised host OS kernel, root memory scraping, or physical hardware side channels.
- Python's garbage collector may retain transient copies of immutable `bytes` objects prior to process exit; `ManagedKey.destroy()` provides best-effort in-place scrubbing of mutable `bytearray` buffers.

## Reporting a Vulnerability
Please report suspected vulnerabilities privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) rather than opening a public issue. Reports receive an acknowledgement within 72 hours.
