# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [2.0.0] - 2026-12-29
### Changed
- **Consolidated `src/secure_messaging_lab/` Package:** Retired legacy flat `core/` and parallel `v1`/`v2` files in favor of unidirectional architectural layers (`primitives`, `protocols`, `governance`, `storage`, `educational`, `ui`).
- **Cryptographic Baseline Upgrade:** Raised minimum `cryptography` floor to `>=47.0.0` (CVE-2026-26007 / CVE-2026-34073 / CVE-2026-39892 safe), enforced prime-only ECDSA (`P-256`/`P-384`), RSA-3072+ OAEP/PSS, and OWASP 2026 Argon2id with Unicode NFKC normalization.
- **Decoupled 6-Tab Streamlit 1.69+ UI:** Moved all presentation logic into `src/secure_messaging_lab/ui/app.py` with `csml-lab` CLI launcher and hardened `.streamlit/config.toml`.

### Added
- **EncryptedSQLiteVault:** Hardened SQLite persistence (`WAL`, `FULL`, `0600`, Argon2id KEK, parameterized SQL, row-bound AEAD AAD).
- **Hoang et al. STREAM File Cipher:** Anti-reorder, anti-duplication, anti-truncation chunked AEAD with atomic disk writes.
- **Signal Double Ratchet §3 & SIGMA AKE:** Transactional rollback on tamper, `MAX_SKIP=1000`, FIFO skipped-key cap `2000`, Forward Secrecy, and 1-RTT Post-Compromise Security.
- **Zero-Trust DevSecOps & Codespaces:** Added `.devcontainer/devcontainer.json`, `pyproject.toml`, SHA-pinned GitHub Actions (`ci.yml`, `workflow-security.yml` with `zizmor`), Dependabot, `.pre-commit-config.yaml`, 6 canonical RFC/NIST KATs, Hypothesis adversarial tests, and headless `AppTest` UI tests (`>=95%` branch coverage).

## [1.0.0] - 2024-05-30
### Added
- **Final Integration (M35):** Consolidated all 34 prior milestones into a single, cohesive architecture.
- **Continuous Integration (CI):** Added GitHub Actions workflows enforcing Pytest coverage, `ruff` linting, `bandit` static analysis, and `pip-audit` dependency checks.
- **Automated Validation:** New `test_integration_v1.py` proves unbroken End-to-End flow spanning KMS, Lifecycles, E2EE, Ratchets, and Auditing.
- **Security Documentation:** Introduced `SECURITY.md` to explicitly define the educational scope and limitations of the project.
- **Performance Optimization:** Implemented `st.cache_resource` in the UI to prevent expensive SQLite re-instantiations.

### Changed
- Configured all dependencies to strictly pinned versions in `requirements.txt` to prevent future upstream supply chain breaks.

### Security
- Verified that all cryptographic operations rely exclusively on the vetted `cryptography` library primitives.
- Confirmed SQLite schemas never store plaintext session keys, message keys, or chain keys.
