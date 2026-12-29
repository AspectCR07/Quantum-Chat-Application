"""Invites, the hybrid key schedule and authenticated encryption."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL = b"qchat/1 "
INVITE_BYTES = 20
PAD_BLOCK = 256


def hkdf(secret: bytes, info: bytes, length: int = 32, salt: bytes | None = None) -> bytes:
    return HKDF(hashes.SHA256(), length, salt, PROTOCOL + info).derive(secret)


def mac(key: bytes, *parts: bytes) -> bytes:
    h = hmac.new(key, digestmod=hashlib.sha256)
    for part in parts:
        h.update(len(part).to_bytes(4, "big") + part)
    return h.digest()


class Invite:
    """A 160-bit shared secret. The relay only ever learns a one-way room id."""

    def __init__(self, secret: bytes):
        if len(secret) != INVITE_BYTES:
            raise ValueError("invite has the wrong length")
        self.room = hkdf(secret, b"room id", 16).hex()
        self.psk = hkdf(secret, b"pre-shared key")
        text = base64.b32encode(secret).decode()
        self.text = "-".join(text[i : i + 4] for i in range(0, len(text), 4))

    @classmethod
    def new(cls) -> "Invite":
        return cls(secrets.token_bytes(INVITE_BYTES))

    @classmethod
    def parse(cls, text: str) -> "Invite":
        compact = "".join(text.split()).replace("-", "").upper()
        try:
            return cls(base64.b32decode(compact))
        except (binascii.Error, ValueError):
            raise ValueError("That invite is not complete. Copy all 32 characters.") from None


class SealedStream:
    """One direction of an ordered AES-256-GCM channel. The sequence number is the nonce."""

    def __init__(self, key: bytes, context: bytes):
        self._aead, self._context, self._seq = AESGCM(key), context, 0

    def _next(self) -> bytes:
        nonce = self._seq.to_bytes(12, "big")
        self._seq += 1
        return nonce

    def seal(self, plaintext: bytes) -> bytes:
        return self._aead.encrypt(self._next(), plaintext, self._context)

    def open(self, ciphertext: bytes) -> bytes:
        return self._aead.decrypt(self._next(), ciphertext, self._context)


class MessageChain:
    """Per-direction ratchet. Each message key mixes in fresh KEM and BB84 secrets.

    Advancing overwrites the chain key, so a later compromise does not expose
    earlier messages.
    """

    def __init__(self, chain_key: bytes, context: bytes):
        self._chain, self._context = chain_key, context

    def _derive(self, kem_secret: bytes, qkd_key: bytes, xid: str) -> tuple[bytes, bytes, bytes]:
        info = b"message" + self._context + xid.encode()
        okm = hkdf(kem_secret + qkd_key, info, 76, salt=self._chain)
        return okm[:32], okm[32:64], okm[64:]

    def encrypt(self, kem_secret: bytes, qkd_key: bytes, xid: str, text: str) -> bytes:
        chain, key, nonce = self._derive(kem_secret, qkd_key, xid)
        sealed = AESGCM(key).encrypt(nonce, pad(text.encode()), self._context + xid.encode())
        self._chain = chain
        return sealed

    def decrypt(self, kem_secret: bytes, qkd_key: bytes, xid: str, sealed: bytes) -> str:
        chain, key, nonce = self._derive(kem_secret, qkd_key, xid)
        text = unpad(AESGCM(key).decrypt(nonce, sealed, self._context + xid.encode())).decode()
        self._chain = chain
        return text


def pad(data: bytes) -> bytes:
    """Length-prefix and zero-fill to a multiple of 256 bytes, hiding the exact length."""
    framed = len(data).to_bytes(4, "big") + data
    return framed + bytes(-len(framed) % PAD_BLOCK)


def unpad(data: bytes) -> bytes:
    size = int.from_bytes(data[:4], "big")
    if len(data) < 4 or size > len(data) - 4:
        raise ValueError("bad padding")
    return data[4 : 4 + size]


def safety_code(root: bytes, transcript: bytes) -> str:
    """Sixty digits both people can compare to rule out a machine in the middle."""
    digest = int.from_bytes(hkdf(root, b"safety code" + transcript, 32), "big") % 10**60
    digits = f"{digest:060d}"
    return " ".join(digits[i : i + 5] for i in range(0, 60, 5))
