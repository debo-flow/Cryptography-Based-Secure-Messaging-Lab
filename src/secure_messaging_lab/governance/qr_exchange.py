"""Ed25519-Signed Ephemeral QR Public-Key Bundles, PNG Rendering, and Safety Numbers."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets
import time
from typing import Any

import qrcode

from secure_messaging_lab.exceptions import (
    AuthenticationError,
    ProtocolError,
    ReplayAttackError,
    ValidationError,
)
from secure_messaging_lab.primitives.asymmetric import IdentityKeyPair


class QRExchangeManager:
    """Creates, renders, and verifies replay-resistant out-of-band key exchange bundles."""

    DOMAIN = b"CSML-QR-BUNDLE-v1:"
    MAX_CLOCK_SKEW_SECONDS = 60

    def __init__(self) -> None:
        self._seen_nonces: set[str] = set()

    @staticmethod
    def safety_number(id_a: str, pub_a: bytes, id_b: str, pub_b: bytes) -> str:
        """Compute canonical symmetric 60-digit out-of-band Safety Number (5,200x SHA-512)."""
        pair = sorted([(id_a.encode("utf-8"), pub_a), (id_b.encode("utf-8"), pub_b)])
        digest = b"".join(uid + pk for uid, pk in pair)
        for _ in range(5200):
            digest = hashlib.sha512(digest).digest()
        groups = [
            f"{int.from_bytes(digest[i : i + 5], 'big') % 100_000:05d}" for i in range(0, 60, 5)
        ]
        return " ".join(groups)

    @classmethod
    def create_signed_bundle(
        cls,
        identity: IdentityKeyPair,
        x25519_pub: bytes,
        ttl_seconds: int = 300,
    ) -> str:
        if len(x25519_pub) != 32:
            raise ValidationError("x25519_pub must be 32 bytes")
        if not (10 <= ttl_seconds <= 3600):
            raise ValidationError("QR bundle TTL must be between 10 and 3600 seconds")
        now = int(time.time())
        body: dict[str, Any] = {
            "v": 1,
            "user_id": identity.user_id,
            "ed25519_pub": base64.urlsafe_b64encode(identity.signing_public_bytes).decode("ascii"),
            "x25519_pub": base64.urlsafe_b64encode(x25519_pub).decode("ascii"),
            "iat": now,
            "exp": now + ttl_seconds,
            "nonce": secrets.token_hex(16),
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = identity.sign(cls.DOMAIN + canonical)
        envelope = {
            "payload": body,
            "sig": base64.urlsafe_b64encode(sig).decode("ascii"),
        }
        return json.dumps(envelope, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def render_qr_png(bundle_json: str, *, box_size: int = 8, border: int = 4) -> bytes:
        """Render a signed QR bundle payload into PNG bytes via qrcode + Pillow."""
        if not bundle_json.strip():
            raise ValidationError("QR payload must be non-empty")
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=box_size,
            border=border,
        )
        qr.add_data(bundle_json)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()

    def verify_bundle(self, raw_json: str, now: int | None = None) -> dict[str, Any]:
        try:
            env = json.loads(raw_json)
            body: dict[str, Any] = env["payload"]
            sig = base64.urlsafe_b64decode(env["sig"])
            ed_pub = base64.urlsafe_b64decode(body["ed25519_pub"])
            x_pub = base64.urlsafe_b64decode(body["x25519_pub"])
        except (KeyError, ValueError, TypeError) as exc:
            raise AuthenticationError("Malformed QR key bundle") from exc

        if body.get("v") != 1 or len(x_pub) != 32:
            raise AuthenticationError("Unsupported QR bundle version or invalid X25519 key")

        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        IdentityKeyPair.verify(ed_pub, sig, self.DOMAIN + canonical)

        current = int(time.time()) if now is None else now
        if current > int(body["exp"]) or current < int(body["iat"]) - self.MAX_CLOCK_SKEW_SECONDS:
            raise ProtocolError("QR key bundle expired or timestamp outside allowed clock skew")

        nonce = str(body["nonce"])
        if nonce in self._seen_nonces:
            raise ReplayAttackError("QR key bundle replay detected")
        self._seen_nonces.add(nonce)
        return {
            "user_id": str(body["user_id"]),
            "ed25519_pub": ed_pub,
            "x25519_pub": x_pub,
            "nonce": nonce,
            "exp": int(body["exp"]),
        }
