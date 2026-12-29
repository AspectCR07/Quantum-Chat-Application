"""Two sessions joined by a network the test controls completely."""
import asyncio

import pytest

from qchat import bb84, session as sess
from qchat.crypto import Invite
from qchat.session import Session, SessionFailed, pack, unpack


class Wire:
    def __init__(self, intercept=0.0, noise=0.0, psk_b=None, block=32768):
        self.intercept, self.noise = intercept, noise
        self.tamper = lambda sender, frame: [frame]
        self.frames, self.events = [], {"a": [], "b": []}
        self.drop_quantum = False
        psk = Invite.new().psk
        self.queue = asyncio.Queue()
        self.batches = {}
        self.a = self._make("a", "b", psk, "Alice", block)
        self.b = self._make("b", "a", psk_b or psk, "Bob", block)

    def _make(self, me, other, psk, name, block):
        return Session(
            psk,
            name,
            lambda f: self.queue.put_nowait(("frame", me, other, f)),
            lambda q: self.queue.put_nowait(("quantum", me, other, q)),
            lambda event, data: self.events[me].append((event, data)),
            block,
        )

    async def pump(self):
        while True:
            kind, me, other, item = await self.queue.get()
            if kind == "frame":
                self.frames.append((me, item))
                for frame in self.tamper(me, item):
                    getattr(self, other).on_frame(frame)
            elif self.drop_quantum:
                pass
            elif item["t"] == "photons":
                n = len(sess.unb64(item["bits"])) * 8
                self.batches[item["xid"]], _ = bb84.transmit(
                    unpack(item["bits"], n), unpack(item["bases"], n), self.intercept, self.noise
                )
                getattr(self, other).on_quantum({"t": "photons", "xid": item["xid"]})
            else:
                batch = self.batches.pop(item["xid"])
                bits = batch.measure(unpack(item["bases"], batch.n))
                getattr(self, me).on_quantum(
                    {"t": "outcomes", "xid": item["xid"], "bits": pack(bits)}
                )

    async def __aenter__(self):
        self.task = asyncio.create_task(self.pump())
        self.a.start()
        self.b.start()
        await self.settle()
        return self

    async def settle(self):
        for _ in range(50):
            await asyncio.sleep(0)

    async def __aexit__(self, *_):
        self.a.close()
        self.b.close()
        self.task.cancel()

    def texts(self, who):
        return [d["text"] for e, d in self.events[who] if e == "text"]

    def names(self, who):
        return [e for e, _ in self.events[who]]


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 60))


def quiet(_report):
    pass


def test_messages_both_ways():
    async def go():
        async with Wire() as w:
            assert w.a.established and w.b.established
            assert (w.a.peer_name, w.b.peer_name) == ("Bob", "Alice")
            assert w.a.safety == w.b.safety and len(w.a.safety) == 71
            for i in range(3):
                assert (await w.a.send_text(f"to bob {i} ü🔑", quiet)).abort is None
                assert (await w.b.send_text(f"to alice {i}", quiet)).abort is None
            assert w.texts("b") == [f"to bob {i} ü🔑" for i in range(3)]
            assert w.texts("a") == [f"to alice {i}" for i in range(3)]

    run(go())


def test_simultaneous_sending_keeps_order():
    async def go():
        async with Wire(noise=0.01) as w:
            jobs = [s.send_text(f"{i}", quiet) for i in range(4) for s in (w.a, w.b)]
            reports = await asyncio.gather(*jobs)
            assert not any(r.abort for r in reports)
            assert w.texts("a") == w.texts("b") == ["0", "1", "2", "3"]

    run(go())


def test_noise_is_corrected_and_longest_message_fits():
    async def go():
        async with Wire(noise=0.03) as w:
            text = "🔑" * sess.MAX_TEXT
            report = await w.a.send_text(text, quiet)
            assert report.abort is None and report.corrected > 100
            assert w.texts("b") == [text]
            with pytest.raises(ValueError):
                await w.a.send_text(text + "x", quiet)

    run(go())


@pytest.mark.parametrize("block", sess.BLOCK_SIZES)
def test_eavesdropper_blocks_message_then_chat_recovers(block):
    async def go():
        async with Wire(intercept=1.0, block=block) as w:
            before = len(w.frames)
            report = await w.a.send_text("secret", quiet)
            await w.settle()
            assert report.abort == "qber" and 0.2 < report.qber < 0.3
            assert w.texts("b") == []
            incoming = w.events["b"][-1][1]["report"]
            assert incoming.abort == "qber" and incoming.errors == report.errors
            # start and sift from A, bases and qber from B: no message frame.
            assert [who for who, _ in w.frames[before:]] == ["a", "b", "a", "b"]
            w.intercept = 0.0
            assert (await w.a.send_text("again", quiet)).abort is None
            assert w.texts("b") == ["again"]

    run(go())


def test_partial_interception_is_never_unsafe():
    async def go():
        async with Wire() as w:
            for f in (0.05, 0.1, 0.2, 0.3, 0.4, 0.5):
                w.intercept = f
                r = await w.a.send_text("x", quiet)
                assert r.abort in ("qber", "short_key") or r.secret_bits >= 256

    run(go())


def test_wrong_invite_fails():
    async def go():
        async with Wire(psk_b=b"z" * 32) as w:
            assert w.a.failed and w.b.failed
            assert not w.a.established and not w.b.established

    run(go())


@pytest.mark.parametrize("target", [sess.HELLO, sess.KEM, sess.CONFIRM])
@pytest.mark.parametrize("position", [1, 40, -1])
def test_tampered_handshake_never_establishes_both(target, position):
    async def go():
        w = Wire()

        def tamper(_sender, frame):
            if frame[0] != target:
                return [frame]
            bad = bytearray(frame)
            bad[position if position < len(bad) else -1] ^= 1
            return [bytes(bad)]

        w.tamper = tamper
        async with w:
            assert w.a.failed or w.b.failed
            assert "established" not in w.names("a") or "established" not in w.names("b")

    run(go())


@pytest.mark.parametrize("attack", ["flip", "replay", "truncate", "empty", "reflect"])
def test_active_attack_on_messages_closes_session(attack):
    async def go():
        async with Wire() as w:
            def tamper(sender, frame):
                if sender != "a":
                    return [frame]
                if attack == "flip":
                    return [frame[:-1] + bytes([frame[-1] ^ 1])]
                if attack == "replay":
                    return [frame, frame]
                if attack == "truncate":
                    return [frame[:10]]
                if attack == "empty":
                    return [b""]
                w.a.on_frame(frame)
                return []

            w.tamper = tamper
            with pytest.raises(SessionFailed):
                report = await w.a.send_text("secret", quiet)
                assert report.abort  # B closed; A must not believe it was delivered
                raise SessionFailed
            assert w.a.failed or w.b.failed
            assert w.texts("b") in ([], ["secret"][:0])

    sess_timeout, sess.STEP_TIMEOUT = sess.STEP_TIMEOUT, 1.0
    try:
        run(go())
    finally:
        sess.STEP_TIMEOUT = sess_timeout


def test_dropped_qubits_time_out_and_next_message_works(monkeypatch):
    monkeypatch.setattr(sess, "STEP_TIMEOUT", 1.0)

    async def go():
        async with Wire() as w:
            w.drop_quantum = True
            assert (await w.a.send_text("lost", quiet)).abort == "timeout"
            w.drop_quantum = False
            assert (await w.a.send_text("kept", quiet)).abort is None
            assert w.texts("b") == ["kept"]

    run(go())


def test_handshake_timeout(monkeypatch):
    monkeypatch.setattr(sess, "HANDSHAKE_TIMEOUT", 0.05)

    async def go():
        w = Wire()
        w.tamper = lambda *_: []
        async with w:
            await asyncio.sleep(0.2)
            assert w.names("a") == w.names("b") == ["failed"]

    run(go())


def test_malicious_quantum_replies_do_not_crash():
    async def go():
        async with Wire() as w:
            original = w.b.on_quantum

            def garbage(msg):
                if msg["t"] == "outcomes":
                    msg = {**msg, "bits": "AAAA"}
                original(msg)

            w.b.on_quantum = garbage
            assert (await w.a.send_text("x", quiet)).abort == "protocol"
            w.b.on_quantum = original
            assert (await w.a.send_text("y", quiet)).abort is None

    run(go())


def test_plaintext_and_names_never_appear_on_the_wire():
    async def go():
        async with Wire() as w:
            await w.a.send_text("ATTACK AT DAWN", quiet)
            traffic = b"".join(f for _, f in w.frames)
            assert b"DAWN" not in traffic and b"Alice" not in traffic

    run(go())


def test_close_during_exchange_releases_sender():
    async def go():
        async with Wire() as w:
            w.drop_quantum = True
            job = asyncio.create_task(w.a.send_text("x", quiet))
            await w.settle()
            w.a.close()
            with pytest.raises(SessionFailed):
                await job

    run(go())
