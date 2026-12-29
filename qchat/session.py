"""End-to-end session between two peers.

A Session never touches the network. It is given frames, and hands frames back
through callbacks, so the relay between the two peers can be treated as hostile.

Handshake
    HELLO    nonce, X25519 key, ML-KEM-768 key; authenticated by the invite secret
    KEM      ML-KEM ciphertext from the peer with the larger nonce
    CONFIRM  proof that both sides derived the same keys over the same transcript

Each message then runs one exchange over the sealed control channel
    start    S>R  block size and a fresh ML-KEM key
    photons  S>R  qubits, over the (simulated) quantum channel
    bases    R>S  measurement bases, sent only once measuring is done; KEM ciphertext
    sift     S>R  sender's bases, a random quarter of the sifted bits, shuffle seed
    qber     R>S  number of wrong test bits; both sides decide independently
    parity   R>S  Cascade queries, answered one round at a time
    verify   R>S  64-bit universal hash of the corrected key
    message  S>R  privacy amplification seed and the encrypted message
    ack      R>S  delivered
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from . import bb84, cascade, privacy
from .crypto import PROTOCOL, MessageChain, SealedStream, hkdf, mac, safety_code

BLOCK_SIZES = (16384, 32768, 65536, 131072)
DEFAULT_BLOCK = 32768
MAX_TEXT = 4000
MAX_NAME = 32
SAMPLE = 32  # qubits shown in the interface
HANDSHAKE_TIMEOUT = 20.0
STEP_TIMEOUT = 20.0

HELLO, KEM, CONFIRM, SEALED = 1, 2, 3, 4
MLKEM_PK, MLKEM_CT, MAC = 1184, 1088, 32
HELLO_BODY = 1 + 32 + 32 + MLKEM_PK

# Reasons an exchange can end without a key. They are the only values accepted
# from the peer, so nothing free-form reaches the interface.
ABORT_REASONS = ("qber", "short_key", "uncorrected", "timeout", "protocol")


class SessionFailed(Exception):
    """The session can no longer be trusted. All keys are dropped."""


class ExchangeAborted(Exception):
    def __init__(self, reason: str, peer_knows: bool = False):
        super().__init__(reason)
        self.reason, self.peer_knows = reason, peer_knows


@dataclass
class Report:
    """What one side legitimately knows about one exchange, for the interface."""

    xid: str
    outgoing: bool
    qubits: int = 0
    stage: str = "start"
    sifted: int | None = None
    tested: int | None = None
    errors: int | None = None
    qber: float | None = None
    corrected: int | None = None
    leaked: int | None = None
    secret_bits: int | None = None
    parity_rounds: int = 0
    ms: int | None = None
    abort: str | None = None
    sample: dict[str, list[int]] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return dict(self.__dict__)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: Any, size: int | None = None) -> bytes:
    if not isinstance(text, str):
        raise ValueError("expected base64 text")
    data = base64.b64decode(text, validate=True)
    if size is not None and len(data) != size:
        raise ValueError("wrong field length")
    return data


def pack(bits: np.ndarray) -> str:
    return b64(np.packbits(bits).tobytes())


def unpack(text: Any, n: int) -> np.ndarray:
    return np.unpackbits(np.frombuffer(unb64(text, (n + 7) // 8), dtype=np.uint8))[:n]


def whole(value: Any, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("number out of range")
    return value


def clean_name(value: Any) -> str:
    text = "".join(c for c in str(value) if c.isprintable()).strip()[:MAX_NAME]
    return text or "Guest"


class Session:
    def __init__(
        self,
        psk: bytes,
        name: str,
        send_frame: Callable[[bytes], None],
        send_quantum: Callable[[dict], None],
        emit: Callable[[str, dict], None],
        block: int = DEFAULT_BLOCK,
    ):
        self.block = block
        self.tag = secrets.token_hex(8)
        self.established = False
        self.failed = False
        self.peer_name = ""
        self.safety = ""
        self._psk, self._name = psk, clean_name(name)
        self._send_frame, self._send_quantum, self._emit = send_frame, send_quantum, emit
        self._mac_key = hkdf(psk, b"handshake mac")
        self._x = X25519PrivateKey.generate()
        self._kem = MLKEM768PrivateKey.generate()
        self._nonce = secrets.token_bytes(32)
        self._hello = b""
        self._peer_hello = b""
        self._keys_ready = False
        self._confirm_out = self._confirm_in = b""
        self._out: SealedStream | None = None
        self._in: SealedStream | None = None
        self._chain_out: MessageChain | None = None
        self._chain_in: MessageChain | None = None
        self._role = self._peer_role = ""
        self._sent = self._received = 0
        self._send_lock = asyncio.Lock()
        self._inbox: dict[str, asyncio.Queue] = {}
        self._incoming: asyncio.Task | None = None
        self._watchdog: asyncio.Task | None = None

    # ---- lifecycle -------------------------------------------------------

    def start(self) -> None:
        body = (
            bytes([HELLO])
            + self._nonce
            + self._x.public_key().public_bytes_raw()
            + self._kem.public_key().public_bytes_raw()
        )
        self._hello = body + mac(self._mac_key, body)
        self._send_frame(self._hello)
        self._watchdog = asyncio.create_task(self._watch_handshake())

    async def _watch_handshake(self) -> None:
        await asyncio.sleep(HANDSHAKE_TIMEOUT)
        if not self.established:
            self._fail("The other side did not finish the handshake.")

    def close(self) -> None:
        """Drop key material and wake anything still waiting."""
        self.failed = True
        self.established = False
        for task in (self._incoming, self._watchdog):
            if task and task is not asyncio.current_task():
                task.cancel()
        for queue in self._inbox.values():
            queue.put_nowait(("closed", {}))
        self._psk = self._mac_key = self._confirm_in = self._confirm_out = b""
        self._x = self._kem = self._out = self._in = None  # type: ignore[assignment]
        self._chain_out = self._chain_in = None

    def _fail(self, reason: str) -> None:
        if not self.failed:
            self.close()
            self._emit("failed", {"reason": reason})

    # ---- inbound ---------------------------------------------------------

    def on_frame(self, frame: bytes) -> None:
        """Process one classical frame. Anything malformed or forged ends the session."""
        if self.failed:
            return
        try:
            kind = frame[0] if frame else 0
            if kind == HELLO:
                self._on_hello(frame)
            elif kind == KEM:
                self._on_kem(frame)
            elif kind == CONFIRM:
                self._on_confirm(frame)
            elif kind == SEALED and self.established and self._in:
                self._on_control(json.loads(self._in.open(frame[1:])))
            else:
                raise SessionFailed("unexpected frame")
        except (SessionFailed, InvalidTag, ValueError, KeyError, TypeError, AttributeError):
            self._fail(
                "A message failed its authenticity check, so the session was closed. "
                "Someone may be tampering with the connection."
            )

    def on_quantum(self, msg: dict) -> None:
        """Quantum channel events. They are unauthenticated by nature: tampering shows up as errors."""
        queue = self._inbox.get(str(msg.get("xid")))
        if queue is not None and msg.get("t") in ("photons", "outcomes"):
            queue.put_nowait((msg["t"], msg))

    # ---- handshake -------------------------------------------------------

    def _on_hello(self, frame: bytes) -> None:
        body, tag = frame[:HELLO_BODY], frame[HELLO_BODY:]
        if self._peer_hello or not self._hello or len(frame) != HELLO_BODY + MAC:
            raise SessionFailed("unexpected hello")
        if not hmac.compare_digest(tag, mac(self._mac_key, body)):
            raise SessionFailed("hello not authenticated")
        peer_nonce = body[1:33]
        if peer_nonce == self._nonce:
            raise SessionFailed("reflected hello")
        self._peer_hello = frame
        self._role, self._peer_role = ("A", "B") if self._nonce < peer_nonce else ("B", "A")
        if self._role == "B":
            peer_key = MLKEM768PublicKey.from_public_bytes(body[65:])
            shared, ciphertext = peer_key.encapsulate()
            signed = bytes([KEM]) + ciphertext
            tag = mac(self._mac_key, signed, self._peer_hello, self._hello)
            self._send_frame(signed + tag)
            self._derive_keys(shared, ciphertext)

    def _on_kem(self, frame: bytes) -> None:
        if self._role != "A" or self._keys_ready or len(frame) != 1 + MLKEM_CT + MAC:
            raise SessionFailed("unexpected key encapsulation")
        signed, tag = frame[:-MAC], frame[-MAC:]
        if not hmac.compare_digest(
            tag, mac(self._mac_key, signed, self._hello, self._peer_hello)
        ):
            raise SessionFailed("key encapsulation not authenticated")
        self._derive_keys(self._kem.decapsulate(signed[1:]), signed[1:])

    def _derive_keys(self, kem_secret: bytes, ciphertext: bytes) -> None:
        peer_x = X25519PublicKey.from_public_bytes(self._peer_hello[33:65])
        x_secret = self._x.exchange(peer_x)  # raises on an all-zero result
        first, second = self._hello, self._peer_hello
        if self._role == "B":
            first, second = second, first
        th = hashlib.sha256(PROTOCOL + first + second + ciphertext).digest()
        root = hkdf(kem_secret + x_secret, b"root" + th, salt=self._psk)

        def key(label: str, role: str) -> bytes:
            return hkdf(root, f"{label} {role}".encode() + th)

        def context(label: str, role: str) -> bytes:
            return f"{label} {role} ".encode() + th

        me, peer = self._role, self._peer_role
        self._out = SealedStream(key("control", me), context("control", me))
        self._in = SealedStream(key("control", peer), context("control", peer))
        self._chain_out = MessageChain(key("chain", me), context("message", me))
        self._chain_in = MessageChain(key("chain", peer), context("message", peer))
        self._confirm_out = mac(key("confirm", me), th)
        self._confirm_in = mac(key("confirm", peer), th)
        self.safety = safety_code(root, th)
        self._keys_ready = True
        self._x = self._kem = None  # type: ignore[assignment]
        self._send_frame(bytes([CONFIRM]) + self._confirm_out)

    def _on_confirm(self, frame: bytes) -> None:
        if not self._keys_ready or self.established:
            raise SessionFailed("unexpected confirmation")
        if not hmac.compare_digest(frame[1:], self._confirm_in):
            raise SessionFailed("key confirmation failed")
        self.established = True
        if self._watchdog:
            self._watchdog.cancel()
        self._control("profile", name=self._name)

    # ---- control channel ---------------------------------------------------

    def _control(self, kind: str, **fields: Any) -> None:
        if not self._out:
            raise SessionFailed("session closed")
        data = json.dumps({"k": kind, **fields}, separators=(",", ":")).encode()
        self._send_frame(bytes([SEALED]) + self._out.seal(data))

    def _on_control(self, msg: dict) -> None:
        kind = msg["k"]
        if kind == "profile":
            if self.peer_name:
                raise SessionFailed("profile sent twice")
            self.peer_name = clean_name(msg["name"])
            self._emit("established", {"peer": self.peer_name, "safety": self.safety})
        elif kind == "start":
            self._begin_receive(msg)
        else:
            queue = self._inbox.get(str(msg["xid"]))
            if queue is not None:  # otherwise a late reply to an exchange we already ended
                queue.put_nowait((kind, msg))

    def _begin_receive(self, msg: dict) -> None:
        xid = str(msg["xid"])
        if xid != f"{self._peer_role}{self._received + 1}":
            raise SessionFailed("exchange out of order")
        self._received += 1
        if self._incoming and not self._incoming.done():
            self._incoming.cancel()  # the sender has given up on the previous one
        # Registered here, not in the task, so photons right behind `start` are not lost.
        self._inbox[xid] = asyncio.Queue()
        self._incoming = asyncio.create_task(self._receive(xid, msg))

    async def _expect(self, xid: str, kind: str) -> dict:
        try:
            got, msg = await asyncio.wait_for(self._inbox[xid].get(), STEP_TIMEOUT)
        except asyncio.TimeoutError:
            raise ExchangeAborted("timeout") from None
        if got == "closed":
            raise SessionFailed("session closed")
        if got == "abort":
            reason = msg.get("reason")
            raise ExchangeAborted(reason if reason in ABORT_REASONS else "protocol", peer_knows=True)
        if got != kind:
            raise ExchangeAborted("protocol")
        return msg

    def _abort(self, report: Report, error: ExchangeAborted) -> None:
        report.abort = error.reason
        report.stage = "aborted"
        if not error.peer_knows and not self.failed:
            self._control("abort", xid=report.xid, reason=error.reason)

    # ---- sending -----------------------------------------------------------

    async def send_text(self, text: str, progress: Callable[[Report], None]) -> Report:
        """Run a fresh key exchange and send `text` under the resulting key.

        If the exchange aborts, the text was never sent in any form. Raises
        SessionFailed when the session ends before delivery is confirmed.
        """
        if not text or len(text) > MAX_TEXT:
            raise ValueError("message is empty or too long")
        async with self._send_lock:
            if not self.established:
                raise SessionFailed("not connected")
            self._sent += 1
            report = Report(f"{self._role}{self._sent}", True, self.block)
            self._inbox[report.xid] = asyncio.Queue()
            began = time.perf_counter()
            try:
                await self._send_exchange(text, report, progress)
            except ExchangeAborted as error:
                self._abort(report, error)
            except (ValueError, KeyError, TypeError, cascade.ReconciliationError):
                self._abort(report, ExchangeAborted("protocol"))
            finally:
                del self._inbox[report.xid]
            report.ms = round((time.perf_counter() - began) * 1000)
            progress(report)
            return report

    async def _send_exchange(
        self, text: str, r: Report, progress: Callable[[Report], None]
    ) -> None:
        n, xid = r.qubits, r.xid
        kem = MLKEM768PrivateKey.generate()
        bits, bases = bb84.random_bits(n), bb84.random_bits(n)
        r.sample = {"bits": bits[:SAMPLE].tolist(), "bases": bases[:SAMPLE].tolist()}
        self._control("start", xid=xid, n=n, ek=b64(kem.public_key().public_bytes_raw()))
        self._send_quantum({"t": "photons", "xid": xid, "bits": pack(bits), "bases": pack(bases)})
        progress(r)

        msg = await self._expect(xid, "bases")
        peer_bases = unpack(msg["bases"], n)
        kem_secret = kem.decapsulate(unb64(msg["ct"], MLKEM_CT))
        sifted = bits[bases == peer_bases]
        k = len(sifted) // 4
        test = bb84.random_subset_mask(len(sifted), k)
        seed = secrets.token_bytes(32)
        r.sample["peer_bases"] = peer_bases[:SAMPLE].tolist()
        r.sifted, r.tested, r.stage = len(sifted), k, "sift"
        self._control(
            "sift",
            xid=xid,
            bases=pack(bases),
            test=pack(test),
            values=pack(sifted[test == 1]),
            seed=b64(seed),
        )
        progress(r)

        msg = await self._expect(xid, "qber")
        r.errors = whole(msg["errors"], 0, k)
        r.qber = r.errors / k if k else 1.0
        key_bits = sifted[test == 0]
        self._check_errors(r, len(key_bits))
        r.stage = "correct"
        progress(r)

        oracle = cascade.ParityOracle(key_bits, seed)
        while True:
            got, msg = await self._expect_either(xid, "parity", "verify")
            if got == "verify":
                break
            queries = np.frombuffer(unb64(msg["q"]), dtype="<u4").reshape(-1, 3)
            answers = oracle.answer(queries)
            r.parity_rounds += 1
            self._control("parities", xid=xid, a=pack(answers))
        r.leaked = oracle.leaked
        r.corrected = whole(msg["fixed"], 0, len(key_bits))
        tag = privacy.toeplitz_hash(
            key_bits, unpack(msg["seed"], len(key_bits) + privacy.TAG_BITS - 1), privacy.TAG_BITS
        )
        if not hmac.compare_digest(np.packbits(tag).tobytes(), unb64(msg["tag"], 8)):
            raise ExchangeAborted("uncorrected")

        amp_seed = bb84.random_bits(len(key_bits) + privacy.KEY_BITS - 1)
        qkd_key = self._amplify(r, key_bits, amp_seed)
        sealed = self._chain_out.encrypt(kem_secret, qkd_key, xid, text)
        self._control("message", xid=xid, seed=pack(amp_seed), body=b64(sealed))
        r.stage = "sent"
        progress(r)
        try:
            await self._expect(xid, "ack")
        except ExchangeAborted:
            # The chain has moved on, so we cannot tell what the peer has. Start over.
            self._fail("Delivery of the last message could not be confirmed.")
            raise SessionFailed("no acknowledgement") from None
        r.stage = "done"

    async def _expect_either(self, xid: str, one: str, other: str) -> tuple[str, dict]:
        queue = self._inbox[xid]
        try:
            got, msg = await asyncio.wait_for(queue.get(), STEP_TIMEOUT)
        except asyncio.TimeoutError:
            raise ExchangeAborted("timeout") from None
        if got in (one, other):
            return got, msg
        queue.put_nowait((got, msg))
        await self._expect(xid, one)  # raises the right error for abort or closed
        raise ExchangeAborted("protocol")

    # ---- receiving ---------------------------------------------------------

    async def _receive(self, xid: str, start: dict) -> None:
        r = Report(xid, False)
        began = time.perf_counter()

        def progress() -> None:
            r.ms = round((time.perf_counter() - began) * 1000)
            self._emit("incoming", {"report": r})

        try:
            text = await self._receive_exchange(start, r, progress)
            r.stage = "done"
            r.ms = round((time.perf_counter() - began) * 1000)
            self._emit("text", {"text": text, "report": r})
        except ExchangeAborted as error:
            self._abort(r, error)
            progress()
        except (ValueError, KeyError, TypeError, cascade.ReconciliationError):
            self._abort(r, ExchangeAborted("protocol"))
            progress()
        except InvalidTag:
            self._fail("A message could not be decrypted, so the session was closed.")
        except SessionFailed:
            pass  # already reported by whoever closed the session
        except asyncio.CancelledError:
            r.abort, r.stage = "timeout", "aborted"
            progress()
            raise
        finally:
            self._inbox.pop(xid, None)

    async def _receive_exchange(
        self, start: dict, r: Report, progress: Callable[[], None]
    ) -> str:
        xid = r.xid
        n = r.qubits = whole(start["n"], min(BLOCK_SIZES), max(BLOCK_SIZES))
        peer_kem = MLKEM768PublicKey.from_public_bytes(unb64(start["ek"], MLKEM_PK))
        progress()

        await self._expect(xid, "photons")
        bases = bb84.random_bits(n)
        self._send_quantum({"t": "measure", "xid": xid, "bases": pack(bases)})
        measured = unpack((await self._expect(xid, "outcomes"))["bits"], n)
        kem_secret, ciphertext = peer_kem.encapsulate()
        r.sample = {"bits": measured[:SAMPLE].tolist(), "bases": bases[:SAMPLE].tolist()}
        self._control("bases", xid=xid, bases=pack(bases), ct=b64(ciphertext))

        msg = await self._expect(xid, "sift")
        peer_bases = unpack(msg["bases"], n)
        seed = unb64(msg["seed"], 32)
        sifted = measured[bases == peer_bases]
        k = len(sifted) // 4
        test = unpack(msg["test"], len(sifted))
        if int(test.sum()) != k:
            raise ExchangeAborted("protocol")
        r.sample["peer_bases"] = peer_bases[:SAMPLE].tolist()
        r.sifted, r.tested, r.stage = len(sifted), k, "sift"
        r.errors = int((sifted[test == 1] != unpack(msg["values"], k)).sum())
        r.qber = r.errors / k if k else 1.0
        self._control("qber", xid=xid, errors=r.errors)
        noisy = sifted[test == 0]
        self._check_errors(r, len(noisy))
        r.stage = "correct"
        progress()

        search = cascade.correct(noisy, seed, r.qber)
        queries = next(search)
        while True:
            self._control("parity", xid=xid, q=b64(queries.astype("<u4").tobytes()))
            r.parity_rounds += 1
            answers = unpack((await self._expect(xid, "parities"))["a"], len(queries))
            try:
                queries = search.send(answers)
            except StopIteration as done:
                key_bits, r.leaked, r.corrected = done.value
                break
        check_seed = bb84.random_bits(len(key_bits) + privacy.TAG_BITS - 1)
        tag = privacy.toeplitz_hash(key_bits, check_seed, privacy.TAG_BITS)
        self._control(
            "verify", xid=xid, seed=pack(check_seed), tag=pack(tag), fixed=r.corrected
        )

        msg = await self._expect(xid, "message")
        amp_seed = unpack(msg["seed"], len(key_bits) + privacy.KEY_BITS - 1)
        qkd_key = self._amplify(r, key_bits, amp_seed)
        text = self._chain_in.decrypt(kem_secret, qkd_key, xid, unb64(msg["body"]))
        if len(text) > MAX_TEXT:
            raise SessionFailed("oversized message")
        self._control("ack", xid=xid)
        return text

    # ---- shared decisions --------------------------------------------------

    @staticmethod
    def _check_errors(r: Report, key_len: int) -> None:
        """Both peers apply this to the same authenticated count, so they always agree."""
        if r.qber > privacy.ABORT_QBER:
            raise ExchangeAborted("qber", peer_knows=True)
        if privacy.secret_length(key_len, r.tested, r.qber, 0) < privacy.KEY_BITS:
            raise ExchangeAborted("short_key", peer_knows=True)

    @staticmethod
    def _amplify(r: Report, key_bits: np.ndarray, seed: np.ndarray) -> bytes:
        r.secret_bits = privacy.secret_length(len(key_bits), r.tested, r.qber, r.leaked)
        if r.secret_bits < privacy.KEY_BITS:
            raise ExchangeAborted("short_key")
        return np.packbits(privacy.toeplitz_hash(key_bits, seed, privacy.KEY_BITS)).tobytes()
