"""Headless Streamlit UI Verification via AppTest and CLI Launcher Tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest
from streamlit.web import cli as stcli

from secure_messaging_lab.ui import launcher

APP_PATH = str(
    Path(__file__).resolve().parents[1] / "src" / "secure_messaging_lab" / "ui" / "app.py"
)


def test_streamlit_app_boots_and_runs_all_six_tabs() -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=45).run()
    assert not at.exception

    # Tab 1: SIGMA AKE + Double Ratchet (exercise responder-first warning, then bidirectional turns)
    at.button(key="init_dr").click().run()
    assert not at.exception
    assert at.session_state["dr_ready"] is True
    at.button(key="send_b").click().run()
    assert not at.exception
    at.button(key="send_a").click().run()
    assert not at.exception
    at.button(key="send_b").click().run()
    assert not at.exception
    assert len(at.session_state["dr_log"]) == 2

    # Tab 2: AEAD + ChaCha20 + Hybrid ECIES + tamper failure path
    at.button(key="run_aead").click().run()
    assert not at.exception
    at.selectbox(key="aead_alg").select("ChaCha20-Poly1305").run()
    at.button(key="run_aead").click().run()
    assert not at.exception
    at.selectbox(key="aead_alg").select("Hybrid X25519 + AES-256-GCM").run()
    at.checkbox(key="aead_tamper").set_value(True).run()
    at.button(key="run_aead").click().run()
    assert not at.exception

    # Tab 3: Ed25519, ECDSA P-256, RSA-3072 PSS, and OWASP Argon2id PHC
    for scheme in ("Ed25519", "ECDSA P-256", "RSA-3072 PSS"):
        at.selectbox(key="sig_scheme").select(scheme).run()
        at.button(key="run_sig").click().run()
        assert not at.exception
    at.text_input(key="pw_kdf").set_value("lab-test-passphrase").run()
    at.button(key="run_kdf").click().run()
    assert not at.exception

    # Tabs 4, 5, 6: STREAM self-test, QR + Vault, Live Self-Audit, Benchmarks, CBC warning
    for btn_key in (
        "run_stream_demo",
        "run_qr",
        "run_vault",
        "run_audit",
        "run_bench",
        "run_cbc_demo",
    ):
        at.button(key=btn_key).click().run()
        assert not at.exception


def test_cli_launcher_invokes_streamlit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stcli, "main", lambda: 0)
    with pytest.raises(SystemExit) as exc:
        launcher.main()
    assert exc.value.code == 0
