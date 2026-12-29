"""Authoritative Key Lifecycle State Machine with Rotation, Revocation, and Zeroization."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from enum import StrEnum

from secure_messaging_lab.exceptions import KeyLifecycleError, ValidationError


class KeyState(StrEnum):
    PENDING = "pending"
    ACTIVE = "active"
    ROTATED = "rotated"
    EXPIRED = "expired"
    REVOKED = "revoked"
    DESTROYED = "destroyed"


@dataclass
class ManagedKey:
    key_id: str
    algorithm: str
    material: bytearray
    created_at: float
    expires_at: float
    state: KeyState = KeyState.ACTIVE

    def check_encrypt_allowed(self, now: float | None = None) -> None:
        current = time.time() if now is None else now
        if self.state in (KeyState.REVOKED, KeyState.DESTROYED):
            raise KeyLifecycleError(f"Key '{self.key_id}' is {self.state.value}")
        if current >= self.expires_at and self.state == KeyState.ACTIVE:
            self.state = KeyState.EXPIRED
        if self.state != KeyState.ACTIVE:
            raise KeyLifecycleError(
                f"Key '{self.key_id}' cannot encrypt in state '{self.state.value}'"
            )

    def check_decrypt_allowed(self) -> None:
        if self.state in (KeyState.REVOKED, KeyState.DESTROYED):
            raise KeyLifecycleError(
                f"Key '{self.key_id}' is {self.state.value}; decryption forbidden"
            )

    def rotate_out(self) -> None:
        if self.state in (KeyState.REVOKED, KeyState.DESTROYED):
            raise KeyLifecycleError(f"Cannot rotate {self.state.value} key '{self.key_id}'")
        self.state = KeyState.ROTATED

    def revoke(self) -> None:
        if self.state != KeyState.DESTROYED:
            self.state = KeyState.REVOKED

    def destroy(self) -> None:
        """Best-effort in-place memory scrubbing (Python GC cannot guarantee zero prior copies)."""
        for idx in range(len(self.material)):
            self.material[idx] = 0
        self.material.clear()
        self.state = KeyState.DESTROYED


class KeyLifecycleManager:
    """Central registry enforcing key rotation, expiry, revocation, and destruction."""

    def __init__(self) -> None:
        self._keys: dict[str, ManagedKey] = {}

    def create_symmetric_key(
        self,
        key_id: str,
        algorithm: str = "AES-256-GCM",
        ttl_seconds: float = 86_400.0,
        key_len: int = 32,
    ) -> ManagedKey:
        if key_id in self._keys:
            raise ValidationError(f"Key ID '{key_id}' already exists")
        if ttl_seconds <= 0 or key_len not in (32,):
            raise ValidationError("ttl_seconds must be positive and key_len must be 32 bytes")
        now = time.time()
        entry = ManagedKey(
            key_id=key_id,
            algorithm=algorithm,
            material=bytearray(secrets.token_bytes(key_len)),
            created_at=now,
            expires_at=now + ttl_seconds,
            state=KeyState.ACTIVE,
        )
        self._keys[key_id] = entry
        return entry

    def rotate_key(
        self, old_key_id: str, new_key_id: str, ttl_seconds: float = 86_400.0
    ) -> ManagedKey:
        old = self.get(old_key_id)
        old.rotate_out()
        return self.create_symmetric_key(
            new_key_id, algorithm=old.algorithm, ttl_seconds=ttl_seconds
        )

    def get(self, key_id: str) -> ManagedKey:
        if key_id not in self._keys:
            raise KeyLifecycleError(f"Unknown key ID '{key_id}'")
        return self._keys[key_id]

    def revoke_and_destroy(self, key_id: str) -> None:
        entry = self.get(key_id)
        entry.revoke()
        entry.destroy()
