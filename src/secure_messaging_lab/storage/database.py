"""Hardened Encrypted SQLite Vault with Row-Bound AEAD AAD and WAL Concurrency."""

from __future__ import annotations

import hmac
import os
import sqlite3
import time
from pathlib import Path

from secure_messaging_lab.exceptions import AuthenticationError, ValidationError
from secure_messaging_lab.primitives.aead import AES256GCMEngine
from secure_messaging_lab.primitives.kdf import (
    OWASP_ARGON2ID_CONSTRAINED,
    Argon2Profile,
    derive_key_argon2id,
    generate_salt,
    hmac_sha256,
)


class EncryptedSQLiteVault:
    """Application-level encrypted SQLite store protecting keys, ratchet sessions, and logs."""

    def __init__(
        self,
        db_path: str | Path,
        master_passphrase: str,
        *,
        kdf_profile: Argon2Profile = OWASP_ARGON2ID_CONSTRAINED,
    ) -> None:
        self._db_path_str = str(db_path)
        self._kdf_profile = kdf_profile

        if self._db_path_str != ":memory:":
            path_obj = Path(self._db_path_str)
            path_obj.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(path_obj.parent, 0o700)

        self._conn = sqlite3.connect(self._db_path_str, timeout=5.0, isolation_level=None)
        if hasattr(self._conn, "enable_load_extension"):
            self._conn.enable_load_extension(False)

        self._apply_hardened_pragmas()
        self._restrict_file_permissions()
        self._init_schema()
        self._kek = self._load_or_init_kek(master_passphrase)
        self._aead = AES256GCMEngine(self._kek)

    def _apply_hardened_pragmas(self) -> None:
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA synchronous = FULL;")
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA temp_store = MEMORY;")
        self._conn.execute("PRAGMA secure_delete = ON;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")

    def _restrict_file_permissions(self) -> None:
        if self._db_path_str == ":memory:" or os.name != "posix":
            return
        for suffix in ("", "-wal", "-shm"):
            target = Path(f"{self._db_path_str}{suffix}")
            if target.exists():
                os.chmod(target, 0o600)

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS vault_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                kdf_salt BLOB NOT NULL,
                kdf_verifier BLOB NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS encrypted_secrets (
                record_id TEXT PRIMARY KEY,
                purpose TEXT NOT NULL,
                ciphertext BLOB NOT NULL,
                updated_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                detail_ciphertext BLOB NOT NULL,
                created_at REAL NOT NULL
            );
            """
        )

    def _load_or_init_kek(self, passphrase: str) -> bytes:
        row = self._conn.execute(
            "SELECT kdf_salt, kdf_verifier FROM vault_meta WHERE id = 1"
        ).fetchone()
        if row is None:
            salt = generate_salt(16)
            kek = derive_key_argon2id(passphrase, salt, profile=self._kdf_profile)
            verifier = hmac_sha256(kek, b"CSML-VAULT-VERIFIER-v1")
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO vault_meta (id, kdf_salt, kdf_verifier, created_at) "
                    "VALUES (1, ?, ?, ?)",
                    (salt, verifier, time.time()),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            self._restrict_file_permissions()
            return kek

        salt, stored_verifier = row
        kek = derive_key_argon2id(passphrase, salt, profile=self._kdf_profile)
        computed = hmac_sha256(kek, b"CSML-VAULT-VERIFIER-v1")
        if not hmac.compare_digest(computed, stored_verifier):
            self.close()
            raise AuthenticationError("Invalid vault master passphrase")
        return kek

    @staticmethod
    def _row_aad(table: str, record_id: str, purpose: str) -> bytes:
        if "|" in record_id or "|" in purpose:
            raise ValidationError("record_id and purpose must not contain delimiter '|'")
        return f"{table}|{record_id}|{purpose}".encode()

    def put_secret(self, record_id: str, purpose: str, plaintext: bytes) -> None:
        aad = self._row_aad("encrypted_secrets", record_id, purpose)
        ct = self._aead.encrypt(plaintext, aad=aad)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO encrypted_secrets (record_id, purpose, ciphertext, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    purpose = excluded.purpose,
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at
                """,
                (record_id, purpose, ct, time.time()),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        self._restrict_file_permissions()

    def get_secret(self, record_id: str, purpose: str) -> bytes:
        row = self._conn.execute(
            "SELECT ciphertext FROM encrypted_secrets WHERE record_id = ? AND purpose = ?",
            (record_id, purpose),
        ).fetchone()
        if row is None:
            raise KeyError(f"Secret '{record_id}' ({purpose}) not found")
        aad = self._row_aad("encrypted_secrets", record_id, purpose)
        return self._aead.decrypt(row[0], aad=aad)

    def delete_secret(self, record_id: str) -> bool:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self._conn.execute(
                "DELETE FROM encrypted_secrets WHERE record_id = ?", (record_id,)
            )
            self._conn.execute("COMMIT")
            return cur.rowcount > 0
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> EncryptedSQLiteVault:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
