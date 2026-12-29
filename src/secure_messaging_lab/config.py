"""Typed runtime settings via pydantic-settings with fail-closed security bounds."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from secure_messaging_lab.primitives.kdf import (
    OWASP_ARGON2ID_BASELINE,
    OWASP_ARGON2ID_CONSTRAINED,
    Argon2Profile,
)


class LabSettings(BaseSettings):
    """Environment-driven settings for secure_messaging_lab (prefix: CSML_)."""

    model_config = SettingsConfigDict(
        env_prefix="CSML_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
    )

    argon2_mode: Literal["baseline", "constrained"] = "constrained"
    stream_chunk_size: int = Field(default=64 * 1024, ge=1024, le=16 * 1024 * 1024)
    qr_ttl_seconds: int = Field(default=300, ge=10, le=3600)
    vault_path: Path = Field(default=Path(".csml_vault/vault.db"))
    max_ratchet_skip: int = Field(default=1000, ge=1, le=5000)

    @property
    def argon2_profile(self) -> Argon2Profile:
        if self.argon2_mode == "baseline":
            return OWASP_ARGON2ID_BASELINE
        return OWASP_ARGON2ID_CONSTRAINED
