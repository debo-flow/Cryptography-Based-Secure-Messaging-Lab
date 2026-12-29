## Summary
- Describe the cryptographic, protocol, governance, or UI changes introduced.

## Security & Verification Checklist
- [ ] All cryptographic primitives rely exclusively on vetted `cryptography >= 47.0.0` APIs.
- [ ] New or modified protocol logic includes adversarial negative tests and RFC/NIST KAT coverage where applicable.
- [ ] `./scripts/verify_all.sh` exits with code `0` (`ruff`, `mypy --strict`, `bandit`, `pytest >= 95%` branch coverage, `pip-audit`, `zizmor`).
- [ ] Documentation (`README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`) updated if trust boundaries changed.
