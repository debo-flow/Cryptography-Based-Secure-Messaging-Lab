"""Typed fail-closed exception hierarchy for secure_messaging_lab."""

from __future__ import annotations


class CryptoLabError(Exception):
    """Base exception for all cryptographic and protocol failures."""


class AuthenticationError(CryptoLabError):
    """Raised when AEAD tag, MAC, signature, or passphrase verification fails."""


class KeyLifecycleError(CryptoLabError):
    """Raised when an operation violates key state, expiry, or usage limits."""


class ProtocolError(CryptoLabError):
    """Raised when a handshake, ratchet, or framing invariant is violated."""


class ReplayAttackError(ProtocolError):
    """Raised when a duplicate message, nonce, or stale counter is detected."""


class ValidationError(CryptoLabError):
    """Raised when caller inputs fail length, type, or domain validation."""
