"""SIGMA-Style Authenticated Key Exchange (X25519 + Ed25519 + HMAC Key Confirmation)."""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from secure_messaging_lab.exceptions import AuthenticationError, ProtocolError
from secure_messaging_lab.primitives.asymmetric import (
    IdentityKeyPair,
    x25519_public_bytes,
    x25519_safe_exchange,
)
from secure_messaging_lab.primitives.kdf import hkdf_sha256, hmac_sha256


def _lp(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data


@dataclass(frozen=True)
class AKEHello:
    initiator_id: str
    initiator_ik: bytes
    initiator_ek: bytes


@dataclass(frozen=True)
class AKEResponse:
    responder_id: str
    responder_ik: bytes
    responder_ek: bytes
    responder_sig: bytes
    responder_mac: bytes


@dataclass(frozen=True)
class AKEFinish:
    initiator_sig: bytes
    initiator_mac: bytes


@dataclass(frozen=True)
class ResponderPendingState:
    root_key: bytes
    expected_mac_key_init: bytes
    transcript: bytes
    expected_initiator_ik: bytes


class AuthenticatedKeyExchange:
    """Three-message mutually authenticated key exchange with forward secrecy."""

    PROTOCOL_ID = b"CSML-SIGMA-AKE-X25519-ED25519-v1"

    @classmethod
    def _transcript(
        cls,
        init_id: str,
        resp_id: str,
        init_ik: bytes,
        resp_ik: bytes,
        init_ek: bytes,
        resp_ek: bytes,
    ) -> bytes:
        return b"".join(
            [
                _lp(cls.PROTOCOL_ID),
                _lp(init_id.encode("utf-8")),
                _lp(resp_id.encode("utf-8")),
                _lp(init_ik),
                _lp(resp_ik),
                _lp(init_ek),
                _lp(resp_ek),
            ]
        )

    @classmethod
    def _derive_session_keys(
        cls, shared_secret: bytes, transcript: bytes
    ) -> tuple[bytes, bytes, bytes]:
        okm = hkdf_sha256(
            shared_secret,
            length=96,
            info=b"CSML-SIGMA-AKE-KEYS-v1",
            salt=hashlib.sha256(transcript).digest(),
        )
        return okm[:32], okm[32:64], okm[64:96]

    @classmethod
    def initiate(cls, alice: IdentityKeyPair) -> tuple[X25519PrivateKey, AKEHello]:
        ek_priv = X25519PrivateKey.generate()
        hello = AKEHello(
            initiator_id=alice.user_id,
            initiator_ik=alice.signing_public_bytes,
            initiator_ek=x25519_public_bytes(ek_priv),
        )
        return ek_priv, hello

    @classmethod
    def respond(
        cls,
        bob: IdentityKeyPair,
        hello: AKEHello,
        expected_initiator_ik: bytes,
    ) -> tuple[ResponderPendingState, AKEResponse]:
        if hello.initiator_id == bob.user_id or hmac.compare_digest(
            hello.initiator_ik, bob.signing_public_bytes
        ):
            raise ProtocolError("Reflection attack detected: peer matches local identity")
        if not hmac.compare_digest(hello.initiator_ik, expected_initiator_ik):
            raise AuthenticationError("Initiator identity key does not match pinned key")

        ek_priv = X25519PrivateKey.generate()
        ek_pub = x25519_public_bytes(ek_priv)
        if hmac.compare_digest(ek_pub, hello.initiator_ek):
            raise ProtocolError("Reflection attack detected: identical ephemeral keys")

        shared = x25519_safe_exchange(ek_priv, hello.initiator_ek)
        transcript = cls._transcript(
            hello.initiator_id,
            bob.user_id,
            hello.initiator_ik,
            bob.signing_public_bytes,
            hello.initiator_ek,
            ek_pub,
        )
        root_key, mac_k_init, mac_k_resp = cls._derive_session_keys(shared, transcript)
        resp = AKEResponse(
            responder_id=bob.user_id,
            responder_ik=bob.signing_public_bytes,
            responder_ek=ek_pub,
            responder_sig=bob.sign(b"RESP-SIG:" + transcript),
            responder_mac=hmac_sha256(mac_k_resp, b"RESP-MAC:" + transcript),
        )
        state = ResponderPendingState(
            root_key=root_key,
            expected_mac_key_init=mac_k_init,
            transcript=transcript,
            expected_initiator_ik=expected_initiator_ik,
        )
        return state, resp

    @classmethod
    def finalize_initiator(
        cls,
        alice: IdentityKeyPair,
        alice_ek_priv: X25519PrivateKey,
        hello: AKEHello,
        resp: AKEResponse,
        expected_responder_ik: bytes,
    ) -> tuple[bytes, AKEFinish]:
        if resp.responder_id == alice.user_id or hmac.compare_digest(
            resp.responder_ik, alice.signing_public_bytes
        ):
            raise ProtocolError("Reflection attack detected on responder message")
        if not hmac.compare_digest(resp.responder_ik, expected_responder_ik):
            raise AuthenticationError("Responder identity key does not match pinned key")

        transcript = cls._transcript(
            alice.user_id,
            resp.responder_id,
            alice.signing_public_bytes,
            resp.responder_ik,
            hello.initiator_ek,
            resp.responder_ek,
        )
        IdentityKeyPair.verify(expected_responder_ik, resp.responder_sig, b"RESP-SIG:" + transcript)
        shared = x25519_safe_exchange(alice_ek_priv, resp.responder_ek)
        root_key, mac_k_init, mac_k_resp = cls._derive_session_keys(shared, transcript)
        expected_mac = hmac_sha256(mac_k_resp, b"RESP-MAC:" + transcript)
        if not hmac.compare_digest(resp.responder_mac, expected_mac):
            raise AuthenticationError("Responder key confirmation MAC invalid")

        finish = AKEFinish(
            initiator_sig=alice.sign(b"INIT-SIG:" + transcript),
            initiator_mac=hmac_sha256(mac_k_init, b"INIT-MAC:" + transcript),
        )
        return root_key, finish

    @classmethod
    def finalize_responder(cls, state: ResponderPendingState, finish: AKEFinish) -> bytes:
        IdentityKeyPair.verify(
            state.expected_initiator_ik,
            finish.initiator_sig,
            b"INIT-SIG:" + state.transcript,
        )
        expected_mac = hmac_sha256(state.expected_mac_key_init, b"INIT-MAC:" + state.transcript)
        if not hmac.compare_digest(finish.initiator_mac, expected_mac):
            raise AuthenticationError("Initiator key confirmation MAC invalid")
        return state.root_key
