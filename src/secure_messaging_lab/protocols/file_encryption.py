"""STREAM Chunked AEAD File Encryption (Hoang et al. 2015 / age / Tink design)."""

from __future__ import annotations

import os
import secrets
import struct
import tempfile
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secure_messaging_lab.exceptions import AuthenticationError, ValidationError
from secure_messaging_lab.primitives.kdf import hkdf_sha256


class StreamFileCipher:
    """Streaming AES-256-GCM file cipher with per-file DEK and anti-reorder/truncation nonces."""

    MAGIC = b"CSML"
    VERSION = 1
    ALG_AES256_GCM = 1
    HEADER_FMT = "!4sBBI16s7s"
    HEADER_LEN = struct.calcsize(HEADER_FMT)
    TAG_LEN = 16
    DEFAULT_CHUNK_SIZE = 64 * 1024
    MIN_CHUNK_SIZE = 1024
    MAX_CHUNK_SIZE = 16 * 1024 * 1024
    MAX_CHUNKS = (1 << 32) - 1

    @staticmethod
    def _derive_file_key(master_key: bytes, file_salt: bytes) -> bytes:
        if len(master_key) != 32:
            raise ValidationError("master_key must be exactly 32 bytes")
        return hkdf_sha256(
            master_key,
            length=32,
            info=b"CSML-STREAM-v1-FILE-DEK",
            salt=file_salt,
        )

    @classmethod
    def _chunk_nonce(cls, base_nonce: bytes, index: int, is_final: bool) -> bytes:
        if not (0 <= index <= cls.MAX_CHUNKS):
            raise ValidationError("STREAM chunk index overflow (> 2^32 - 1 chunks)")
        return base_nonce + struct.pack("!IB", index, 1 if is_final else 0)

    @classmethod
    def encrypt_stream(
        cls,
        src: BinaryIO,
        dst: BinaryIO,
        master_key: bytes,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        aad: bytes = b"",
    ) -> int:
        if not (cls.MIN_CHUNK_SIZE <= chunk_size <= cls.MAX_CHUNK_SIZE):
            raise ValidationError("chunk_size must be between 1 KiB and 16 MiB")
        file_salt = secrets.token_bytes(16)
        base_nonce = secrets.token_bytes(7)
        header = struct.pack(
            cls.HEADER_FMT,
            cls.MAGIC,
            cls.VERSION,
            cls.ALG_AES256_GCM,
            chunk_size,
            file_salt,
            base_nonce,
        )
        aead = AESGCM(cls._derive_file_key(master_key, file_salt))
        chunk_aad = header + aad
        dst.write(header)

        idx = 0
        total_written = len(header)
        buf = src.read(chunk_size)
        while True:
            nxt = src.read(chunk_size)
            is_final = len(nxt) == 0
            nonce = cls._chunk_nonce(base_nonce, idx, is_final)
            ct = aead.encrypt(nonce, buf, chunk_aad)
            dst.write(ct)
            total_written += len(ct)
            if is_final:
                break
            buf = nxt
            idx += 1
        return total_written

    @classmethod
    def decrypt_stream(
        cls,
        src: BinaryIO,
        dst: BinaryIO,
        master_key: bytes,
        aad: bytes = b"",
    ) -> int:
        header = src.read(cls.HEADER_LEN)
        if len(header) != cls.HEADER_LEN:
            raise AuthenticationError("Truncated STREAM header")
        magic, ver, alg, chunk_size, file_salt, base_nonce = struct.unpack(cls.HEADER_FMT, header)
        if magic != cls.MAGIC or ver != cls.VERSION or alg != cls.ALG_AES256_GCM:
            raise AuthenticationError("Invalid STREAM header magic, version, or algorithm")
        if not (cls.MIN_CHUNK_SIZE <= chunk_size <= cls.MAX_CHUNK_SIZE):
            raise AuthenticationError("Invalid STREAM chunk_size in header")

        aead = AESGCM(cls._derive_file_key(master_key, file_salt))
        chunk_aad = header + aad
        ct_chunk_len = chunk_size + cls.TAG_LEN

        idx = 0
        total_pt = 0
        cur = src.read(ct_chunk_len)
        if len(cur) < cls.TAG_LEN:
            raise AuthenticationError("Missing authenticated STREAM payload chunks")
        while True:
            nxt = src.read(ct_chunk_len)
            is_final = len(nxt) == 0
            nonce = cls._chunk_nonce(base_nonce, idx, is_final)
            try:
                pt = aead.decrypt(nonce, cur, chunk_aad)
            except InvalidTag as exc:
                raise AuthenticationError(
                    f"STREAM chunk {idx} authentication, ordering, or truncation failure"
                ) from exc
            dst.write(pt)
            total_pt += len(pt)
            if is_final:
                break
            cur = nxt
            idx += 1
        return total_pt

    @classmethod
    def encrypt_file_atomic(
        cls,
        src_path: Path,
        dst_path: Path,
        master_key: bytes,
        aad: bytes = b"",
    ) -> int:
        """Encrypt a file atomically via a same-directory temp file to avoid partial outputs."""
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=dst_path.parent, prefix=".csml-enc-")
        tmp_path = Path(tmp_name)
        try:
            with src_path.open("rb") as fin, os.fdopen(fd, "wb") as fout:
                written = cls.encrypt_stream(fin, fout, master_key, aad=aad)
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, dst_path)
            return written
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    @classmethod
    def decrypt_file_atomic(
        cls,
        src_path: Path,
        dst_path: Path,
        master_key: bytes,
        aad: bytes = b"",
    ) -> int:
        """Decrypt atomically; deletes temporary output immediately if any chunk fails auth."""
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=dst_path.parent, prefix=".csml-dec-")
        tmp_path = Path(tmp_name)
        try:
            with src_path.open("rb") as fin, os.fdopen(fd, "wb") as fout:
                written = cls.decrypt_stream(fin, fout, master_key, aad=aad)
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, dst_path)
            return written
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
