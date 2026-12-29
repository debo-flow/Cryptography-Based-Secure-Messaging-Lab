"""Signal Double Ratchet Protocol (Spec Section 3) with Transactional State Safety."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
from collections import OrderedDict
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secure_messaging_lab.exceptions import (
    AuthenticationError,
    ProtocolError,
    ReplayAttackError,
    ValidationError,
)
from secure_messaging_lab.primitives.asymmetric import (
    x25519_public_bytes,
    x25519_safe_exchange,
)
from secure_messaging_lab.primitives.kdf import hkdf_sha256


@dataclass(frozen=True)
class RatchetHeader:
    """Unencrypted Double Ratchet message header (authenticated via AEAD AD)."""

    dh_pub: bytes
    pn: int
    n: int

    def to_bytes(self) -> bytes:
        if len(self.dh_pub) != 32:
            raise ValidationError("RatchetHeader dh_pub must be 32 bytes")
        return self.dh_pub + struct.pack("!II", self.pn, self.n)

    @classmethod
    def from_bytes(cls, data: bytes) -> RatchetHeader:
        if len(data) != 40:
            raise ValidationError("Serialized RatchetHeader must be exactly 40 bytes")
        pn, n = struct.unpack("!II", data[32:40])
        return cls(dh_pub=data[:32], pn=pn, n=n)


class DoubleRatchetSession:
    """Forward-secret and post-compromise-secure messaging session."""

    MAX_SKIP: int = 1000
    MAX_TOTAL_SKIPPED: int = 2000

    def __init__(
        self,
        root_key: bytes,
        dhs: X25519PrivateKey,
        dhr: bytes | None,
        cks: bytes | None,
        ckr: bytes | None,
        associated_data: bytes = b"",
    ) -> None:
        if len(root_key) != 32:
            raise ValidationError("Root key must be 32 bytes")
        self.rk = root_key
        self.dhs = dhs
        self.dhr = dhr
        self.cks = cks
        self.ckr = ckr
        self.ns = 0
        self.nr = 0
        self.pn = 0
        self.ad = associated_data
        self.mkskipped: OrderedDict[tuple[bytes, int], bytes] = OrderedDict()
        self._consumed_headers: set[tuple[bytes, int]] = set()

    @staticmethod
    def _kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
        okm = hkdf_sha256(dh_out, length=64, info=b"CSML-DoubleRatchet-RK-v1", salt=rk)
        return okm[:32], okm[32:64]

    @staticmethod
    def _kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
        mk = hmac.new(ck, b"\x01", hashlib.sha256).digest()
        next_ck = hmac.new(ck, b"\x02", hashlib.sha256).digest()
        return next_ck, mk

    @staticmethod
    def _aead_encrypt(mk: bytes, plaintext: bytes, bound_ad: bytes) -> bytes:
        okm = hkdf_sha256(mk, length=44, info=b"CSML-DR-MK-v1", salt=b"\x00" * 32)
        return AESGCM(okm[:32]).encrypt(okm[32:44], plaintext, bound_ad)

    @staticmethod
    def _aead_decrypt(mk: bytes, ciphertext: bytes, bound_ad: bytes) -> bytes:
        okm = hkdf_sha256(mk, length=44, info=b"CSML-DR-MK-v1", salt=b"\x00" * 32)
        try:
            return AESGCM(okm[:32]).decrypt(okm[32:44], ciphertext, bound_ad)
        except InvalidTag as exc:
            raise AuthenticationError("Double Ratchet message authentication failed") from exc

    @classmethod
    def init_alice(
        cls, shared_secret: bytes, bob_dh_pub: bytes, associated_data: bytes = b""
    ) -> DoubleRatchetSession:
        dhs = X25519PrivateKey.generate()
        rk, cks = cls._kdf_rk(shared_secret, x25519_safe_exchange(dhs, bob_dh_pub))
        return cls(rk, dhs, bob_dh_pub, cks, None, associated_data)

    @classmethod
    def init_bob(
        cls, shared_secret: bytes, bob_dh_keypair: X25519PrivateKey, associated_data: bytes = b""
    ) -> DoubleRatchetSession:
        return cls(shared_secret, bob_dh_keypair, None, None, None, associated_data)

    def encrypt(self, plaintext: bytes) -> tuple[RatchetHeader, bytes]:
        if self.cks is None:
            raise ProtocolError("Sending chain uninitialized; responder must receive first message")
        self.cks, mk = self._kdf_ck(self.cks)
        header = RatchetHeader(dh_pub=x25519_public_bytes(self.dhs), pn=self.pn, n=self.ns)
        self.ns += 1
        ct = self._aead_encrypt(mk, plaintext, self.ad + header.to_bytes())
        return header, ct

    def _skip_message_keys(self, until: int) -> None:
        if self.nr + self.MAX_SKIP < until:
            raise ProtocolError(f"Skipped messages exceed MAX_SKIP ({self.MAX_SKIP})")
        if self.ckr is not None and self.dhr is not None:
            while self.nr < until:
                self.ckr, mk = self._kdf_ck(self.ckr)
                self.mkskipped[(self.dhr, self.nr)] = mk
                if len(self.mkskipped) > self.MAX_TOTAL_SKIPPED:
                    self.mkskipped.popitem(last=False)
                self.nr += 1

    def _dh_ratchet(self, header: RatchetHeader) -> None:
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr = header.dh_pub
        self.rk, self.ckr = self._kdf_rk(self.rk, x25519_safe_exchange(self.dhs, self.dhr))
        self.dhs = X25519PrivateKey.generate()
        self.rk, self.cks = self._kdf_rk(self.rk, x25519_safe_exchange(self.dhs, self.dhr))

    def decrypt(self, header: RatchetHeader, ciphertext: bytes) -> bytes:
        key_id = (header.dh_pub, header.n)
        if key_id in self._consumed_headers:
            raise ReplayAttackError("Duplicate or replayed Double Ratchet message detected")

        bound_ad = self.ad + header.to_bytes()
        if key_id in self.mkskipped:
            pt = self._aead_decrypt(self.mkskipped[key_id], ciphertext, bound_ad)
            del self.mkskipped[key_id]
            self._consumed_headers.add(key_id)
            return pt

        snapshot = (
            self.rk,
            self.dhs,
            self.dhr,
            self.cks,
            self.ckr,
            self.ns,
            self.nr,
            self.pn,
            OrderedDict(self.mkskipped),
        )
        try:
            if header.dh_pub != self.dhr:
                self._skip_message_keys(header.pn)
                self._dh_ratchet(header)
            if header.n < self.nr:
                raise ReplayAttackError("Stale message number in current receiving chain")
            self._skip_message_keys(header.n)
            if self.ckr is None:
                raise ProtocolError("Receiving chain uninitialized")
            self.ckr, mk = self._kdf_ck(self.ckr)
            self.nr += 1
            pt = self._aead_decrypt(mk, ciphertext, bound_ad)
            self._consumed_headers.add(key_id)
            return pt
        except Exception:
            (
                self.rk,
                self.dhs,
                self.dhr,
                self.cks,
                self.ckr,
                self.ns,
                self.nr,
                self.pn,
                self.mkskipped,
            ) = snapshot
            raise

    def export_state_bytes(self) -> bytes:
        """Serialize session state to JSON bytes for storage inside EncryptedSQLiteVault."""

        def _b64(b: bytes | None) -> str | None:
            return None if b is None else base64.b64encode(b).decode("ascii")

        dhs_raw = self.dhs.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        payload = {
            "v": 1,
            "rk": _b64(self.rk),
            "dhs": _b64(dhs_raw),
            "dhr": _b64(self.dhr),
            "cks": _b64(self.cks),
            "ckr": _b64(self.ckr),
            "ns": self.ns,
            "nr": self.nr,
            "pn": self.pn,
            "ad": _b64(self.ad),
            "mkskipped": [[_b64(dh), n, _b64(mk)] for (dh, n), mk in self.mkskipped.items()],
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def import_state_bytes(cls, raw: bytes) -> DoubleRatchetSession:
        def _unb64(s: str | None) -> bytes | None:
            return None if s is None else base64.b64decode(s)

        data = json.loads(raw.decode("utf-8"))
        if data.get("v") != 1:
            raise ValidationError("Unsupported Double Ratchet serialized schema version")
        dhs_bytes = _unb64(data["dhs"])
        rk_bytes = _unb64(data["rk"])
        ad_bytes = _unb64(data["ad"])
        if dhs_bytes is None or rk_bytes is None or ad_bytes is None:
            raise ValidationError("Corrupted Double Ratchet state fields")
        session = cls(
            root_key=rk_bytes,
            dhs=X25519PrivateKey.from_private_bytes(dhs_bytes),
            dhr=_unb64(data["dhr"]),
            cks=_unb64(data["cks"]),
            ckr=_unb64(data["ckr"]),
            associated_data=ad_bytes,
        )
        session.ns = int(data["ns"])
        session.nr = int(data["nr"])
        session.pn = int(data["pn"])
        for dh_s, n_val, mk_s in data.get("mkskipped", []):
            dh_b, mk_b = _unb64(dh_s), _unb64(mk_s)
            if dh_b is not None and mk_b is not None:
                session.mkskipped[(dh_b, int(n_val))] = mk_b
        return session
